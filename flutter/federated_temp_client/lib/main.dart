import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:uuid/uuid.dart';
import 'package:flutter_dotenv/flutter_dotenv.dart';

const int gridW = 10;
const int gridH = 10;
const int modelSize = gridW * gridH;

double sigmoid(double x) => 1.0 / (1.0 + exp(x * -1.0));
double exp(double x) => pow(2.718281828459045, x).toDouble();

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await dotenv.load(fileName: ".env");
  runApp(const MaterialApp(home: Home()));
}

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  // ⚠️ IP do PC (servidor FastAPI)
  String serverUrl = dotenv.env['SERVER_URL']!;

  // UUID estável do dispositivo (guardado)
  String deviceId = "";
  String roundClientId = "";
  String authToken = "";

  // Estado global do servidor
  int version = 0;
  String roundId = "";
  List<String> roundClients = [];
  int requiredClients = 3;

  List<double> globalWeights = List.filled(modelSize, 0.0); // Matriz com 0.0

  String status = "Pronto.";
  List<MetricPoint> metricsHistory = [];

  // Crypto: X25519 + HKDF
  final _algo = X25519();
  final _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);

  SimpleKeyPair? myKeyPair;
  String myPubB64 = "";

  // DP didática
  final double clipNorm = 3.0; // limita variação do delta
  final double noiseSigma = 0.20;

  // DP accounting (4.2) — estimativa via RDP p/ Gaussian mechanism
  final double dpDelta = 1e-5;
  int dpRounds = 0;
  double dpEpsilon = 0.0;

  @override
  void initState() {
    super.initState();
    _bootstrap();
  }

  // ============================================================
  // BOOTSTRAP: UUID + chaves + registo + fetch model
  // ============================================================

  Future<void> _bootstrap() async {
    setState(() => status = "Inicializar device_id (UUID)...");
    deviceId = await _getOrCreateDeviceId();
    _newRoundClientId();

    await _initKeys();
    await register();
    await fetchModel();
  }

  Future<String> _getOrCreateDeviceId() async {
    final prefs = await SharedPreferences.getInstance();
    var id = prefs.getString("device_id");
    if (id == null) {
      id = const Uuid().v4();
      await prefs.setString("device_id", id);
    }
    return id;
  }

  void _newRoundClientId() {
    // ID efémero por ronda (2.2): reduz linkage no servidor
    roundClientId = const Uuid().v4();
    authToken = "";
  }

  Future<void> _initKeys() async {
    setState(() => status = "A gerar/recuperar chaves X25519...");
    final prefs = await SharedPreferences.getInstance();

    // chaves por UUID (não por persona)
    final sk = prefs.getString("x25519_sk_$deviceId");
    final pk = prefs.getString("x25519_pk_$deviceId");
    final tok = prefs.getString("auth_token_$deviceId");
    if (tok != null) authToken = tok;

    if (sk != null && pk != null) {
      final skBytes = base64Decode(sk);
      final pkBytes = base64Decode(pk);

      myKeyPair = SimpleKeyPairData(
        skBytes,
        publicKey: SimplePublicKey(pkBytes, type: KeyPairType.x25519),
        type: KeyPairType.x25519,
      );
      myPubB64 = pk;
      return;
    }

    final kp = await _algo.newKeyPair();
    final pub = await kp.extractPublicKey();
    final kpData = await kp.extract();

    final skBytes = kpData.bytes;
    final pkBytes = pub.bytes;

    final skB64 = base64Encode(skBytes);
    final pkB64 = base64Encode(pkBytes);

    await prefs.setString("x25519_sk_$deviceId", skB64);
    await prefs.setString("x25519_pk_$deviceId", pkB64);

    myKeyPair = SimpleKeyPairData(
      skBytes,
      publicKey: SimplePublicKey(pkBytes, type: KeyPairType.x25519),
      type: KeyPairType.x25519,
    );
    myPubB64 = pkB64;
  }

  // ============================================================
  // /register + /model + /clients + /status
  // ============================================================

  Future<void> fetchEvaluation() async {
    final uri = Uri.parse("$serverUrl/evaluate");
    try {
      final resp = await http.get(uri);
      if (resp.statusCode == 200) {
        final j = jsonDecode(resp.body);
        if (j is Map && j["ok"] == true) {
          final acc = (j["accuracy"] as num).toDouble();
          final loss = (j["logloss"] as num).toDouble();
          setState(
            () =>
                status =
                    "$status\nEval: acc=${(acc * 100).toStringAsFixed(1)}% | logloss=${loss.toStringAsFixed(3)} | v${j["version"]}",
          );
          await fetchMetricsHistory();
        }
      }
    } catch (_) {}
  }

  Future<void> fetchMetricsHistory() async {
    final uri = Uri.parse("$serverUrl/metrics/history");
    try {
      final resp = await http.get(uri);
      if (resp.statusCode == 200) {
        final j = jsonDecode(resp.body);
        if (j is Map && j["ok"] == true && j["items"] is List) {
          final items =
              (j["items"] as List)
                  .map(MetricPoint.fromJson)
                  .whereType<MetricPoint>()
                  .toList();
          items.sort((a, b) => a.version.compareTo(b.version));
          setState(() => metricsHistory = items);
        }
      }
    } catch (_) {}
  }

  Future<void> register() async {
    setState(() => status = "A registar no servidor...");
    final uri = Uri.parse("$serverUrl/register");
    final body = jsonEncode({
      "client_id": roundClientId,
      "pubkey_b64": myPubB64,
    });

    try {
      final resp = await http.post(
        uri,
        headers: {"Content-Type": "application/json"},
        body: body,
      );

      if (resp.statusCode != 200) {
        setState(
          () => status = "Register HTTP ${resp.statusCode}: ${resp.body}",
        );
        return;
      }

      final data = jsonDecode(resp.body);
      if (data["ok"] != true) {
        setState(() => status = "Falha registo: ${data["error"] ?? resp.body}");
        return;
      }

      final token = (data["token"] ?? "").toString();
      if (token.isEmpty) {
        setState(() => status = "Registo OK mas token vazio.");
        return;
      }

      authToken = token;
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString("auth_token_$deviceId", authToken);

      setState(() => status = "Registo OK. Token guardado.");
    } catch (e) {
      setState(() => status = "Register exception: $e");
    }
  }

  Future<void> fetchModel() async {
    setState(() => status = "A buscar modelo...");
    final uri = Uri.parse("$serverUrl/model");

    try {
      final resp = await http.get(uri);
      if (resp.statusCode != 200) {
        setState(
          () => status = "GET /model HTTP ${resp.statusCode}: ${resp.body}",
        );
        return;
      }

      final data = jsonDecode(resp.body);

      final newVersion = data["version"];
      final newRoundId = (data["round_id"] ?? "").toString();
      // Se o servidor avançou de ronda, criamos um novo ID efémero (2.2) e re-registramos.
      if (roundId.isNotEmpty &&
          newRoundId.isNotEmpty &&
          newRoundId != roundId) {
        _newRoundClientId();
        await register();
        // re-fetch para obter o round_clients congelado desta ronda
        await fetchModel();
        return;
      }
      final clients =
          (data["round_clients"] as List).map((e) => e.toString()).toList();
      final req = data["required_clients"];
      final weights =
          (data["weights"] as List).map((e) => (e as num).toDouble()).toList();

      setState(() {
        if (newVersion is int) version = newVersion;
        roundId = newRoundId;
        roundClients = clients;
        if (req is int) requiredClients = req;
        globalWeights = weights;
        status =
            "Modelo v$version | roundId=${roundId.substring(0, 8)} | roundClients=${roundClients.length}/$requiredClients";
      });
    } catch (e) {
      setState(() => status = "GET /model exception: $e");
    }
  }

  Future<Map<String, String>> fetchClients() async {
    final uri = Uri.parse("$serverUrl/clients");
    final resp = await http.get(uri);
    if (resp.statusCode != 200) {
      throw Exception("GET /clients HTTP ${resp.statusCode}: ${resp.body}");
    }
    final data = jsonDecode(resp.body);
    if (data["ok"] != true) {
      throw Exception("GET /clients ok=false: ${resp.body}");
    }
    return (data["clients"] as Map).map(
      (k, v) => MapEntry(k.toString(), v.toString()),
    );
  }

  Future<void> fetchStatus() async {
    final uri = Uri.parse("$serverUrl/status");
    try {
      final resp = await http.get(uri);
      setState(() => status = "STATUS ${resp.statusCode}: ${resp.body}");
    } catch (e) {
      setState(() => status = "STATUS exception: $e");
    }
  }

  // ============================================================
  // Simulação + treino local
  // ============================================================

  int trueLabel(int x, int y) {
    final dx = x - 5;
    final dy = y - 5;
    final dist2 = dx * dx + dy * dy;
    return dist2 < 10 ? 1 : 0;
  }

  List<Map<String, int>> generateLocalSamples() {
    final r = Random();

    // cada dispositivo “vê” uma zona diferente (derivada do UUID)
    final seed = roundClientId.codeUnits.fold<int>(0, (a, b) => a + b);
    final rr = Random(seed);

    final cx = rr.nextInt(10);
    final cy = rr.nextInt(10);

    final samples = <Map<String, int>>[];
    for (int i = 0; i < 80; i++) {
      final x = (cx + r.nextInt(5) - 2).clamp(0, 9);
      final y = (cy + r.nextInt(5) - 2).clamp(0, 9);
      final idx = y * gridW + x;

      int yTrue = trueLabel(x, y);
      if (r.nextDouble() < 0.10) yTrue = 1 - yTrue;

      samples.add({"idx": idx, "y": yTrue});
    }
    return samples;
  }

  List<double> trainLocal(List<double> startW) {
    final local = generateLocalSamples();
    final w = List<double>.from(startW);

    const lr = 0.4; // Taxa de aprendizado (Learning Rate)
    const epochs = 5;

    for (int ep = 0; ep < epochs; ep++) {
      local.shuffle();
      for (final s in local) {
        final idx = s["idx"]!;
        final y = s["y"]!;
        final pHat = sigmoid(w[idx]);
        final grad = (y - pHat);
        w[idx] = (w[idx] + lr * grad).clamp(-6.0, 6.0); // limita os pesos
      }
    }
    return w;
  }

  // ============================================================
  // DP: clipping + noise
  // ============================================================

  List<double> clipDelta(List<double> delta, double c) {
    double norm2 = 0.0;
    for (final d in delta) {
      norm2 += d * d;
    }
    final norm = sqrt(norm2);
    if (norm <= c || norm == 0) return delta;

    final scale = c / norm;
    return delta.map((x) => x * scale).toList();
  }

  double gaussian(Random r) {
    final u1 = max(r.nextDouble(), 1e-12);
    final u2 = r.nextDouble();
    return sqrt(-2.0 * log(u1)) * cos(2.0 * pi * u2);
  }

  List<double> addNoise(List<double> delta, double sigma, double c) {
    final r = Random();
    final std = sigma * c;
    return delta.map((x) => x + gaussian(r) * std).toList();
  }

  // ============================================================
  // DP accounting (RDP simplificado para Gaussian mechanism)
  // ============================================================
  double _computeEpsilonGaussianRdp({
    required double
    noiseMultiplier, // aqui = noiseSigma (std = noiseSigma * clipNorm)
    required int rounds,
    required double delta,
  }) {
    // RDP de Gaussian: RDP(α) = α / (2σ^2) para sensibilidade 1
    // Como aplicamos clipping + ruído ao update (1 mecanismo por ronda), compomos por soma de RDP.
    final sig2 = noiseMultiplier * noiseMultiplier;
    if (sig2 <= 0) return double.infinity;

    final orders = <double>[1.25, 1.5, 2, 3, 5, 8, 10, 16, 32, 64, 128];
    double best = double.infinity;
    for (final a in orders) {
      if (a <= 1.0) continue;
      final rdpSingle = a / (2.0 * sig2);
      final rdpTotal = rounds * rdpSingle;
      final eps = rdpTotal + (log(1.0 / delta) / (a - 1.0));
      if (eps < best) best = eps;
    }
    return best;
  }

  // ============================================================
  // Secure Aggregation masks (pairwise) com roundClients congelados
  // ============================================================

  Future<List<double>> makePairwiseMask({
    required String otherId,
    required String otherPubB64,
  }) async {
    final otherPub = SimplePublicKey(
      base64Decode(otherPubB64),
      type: KeyPairType.x25519,
    );

    final secretKey = await _algo.sharedSecretKey(
      keyPair: myKeyPair!,
      remotePublicKey: otherPub,
    );
    final secretBytes = await secretKey.extractBytes();

    // Round binding: roundId + version + ids
    final info = utf8.encode(
      "mask_round:$roundId|v$version|$roundClientId|$otherId",
    );

    final seedKey = await _hkdf.deriveKey(
      secretKey: SecretKey(secretBytes),
      info: info,
      nonce: Uint8List(0),
    );
    final seed = await seedKey.extractBytes();

    final hmac = Hmac.sha256();
    final mask = List<double>.filled(modelSize, 0.0);

    int counter = 0;
    int filled = 0;

    while (filled < modelSize) {
      final msg = utf8.encode("ctr_$counter");
      final mac = await hmac.calculateMac(msg, secretKey: SecretKey(seed));
      final bytes = mac.bytes;

      for (int i = 0; i + 3 < bytes.length && filled < modelSize; i += 4) {
        final v =
            (bytes[i] << 24) |
            (bytes[i + 1] << 16) |
            (bytes[i + 2] << 8) |
            bytes[i + 3];
        final u = (v & 0x7fffffff) / 0x7fffffff;
        final m = (u * 2.0 - 1.0) * 0.8;
        mask[filled++] = m;
      }
      counter++;
    }
    return mask;
  }

  Future<List<double>> applySecureAggregationMask(List<double> delta) async {
    if (roundId.isEmpty) {
      throw Exception("roundId vazio. Faz 'Buscar modelo' primeiro.");
    }
    if (roundClients.length != requiredClients) {
      throw Exception(
        "Ronda não tem $requiredClients clientes (tem ${roundClients.length}). Regista os $requiredClients primeiro.",
      );
    }

    final clientsMap = await fetchClients();

    // Só usamos peers que pertencem ao roundClients congelado
    final peers = roundClients.where((id) => id != roundClientId).toList();

    final masked = List<double>.from(delta);

    for (final otherId in peers) {
      final otherPub = clientsMap[otherId];
      if (otherPub == null) {
        throw Exception(
          "Pubkey em falta para peer=$otherId. Confirma /clients.",
        );
      }

      final mask = await makePairwiseMask(
        otherId: otherId,
        otherPubB64: otherPub,
      );

      // cancelamento determinístico: sinal depende da ordem lexicográfica dos IDs
      final sign = (roundClientId.compareTo(otherId) < 0) ? 1.0 : -1.0;

      for (int i = 0; i < modelSize; i++) {
        masked[i] = masked[i] + sign * mask[i];
      }
    }

    return masked;
  }

  // ============================================================
  // nonce anti-replay
  // ============================================================

  String newNonce() {
    final r = Random.secure();
    final bytes = Uint8List(16);
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = r.nextInt(256);
    }
    return base64UrlEncode(bytes);
  }

  // ============================================================
  // Pipeline completo: train -> DP -> secureAgg -> /update
  // ============================================================

  Future<void> trainDpSecureAndSend() async {
    try {
      if (authToken.isEmpty) {
        setState(() => status = "Sem token. Clica 'Registar' primeiro.");
        return;
      }
      if (roundId.isEmpty) {
        setState(() => status = "Sem roundId. Clica 'Buscar modelo' primeiro.");
        return;
      }

      if (roundClients.length != requiredClients) {
        setState(
          () =>
              status =
                  "Ronda ainda não tem $requiredClients clientes. Regista os $requiredClients e volta a 'Buscar modelo'.",
        );
        return;
      }

      setState(() => status = "Treino local...");
      final localW = trainLocal(globalWeights);

      final delta = List<double>.generate(
        modelSize,
        (i) => localW[i] - globalWeights[i],
      );

      final clipped = clipDelta(delta, clipNorm);
      final noised = addNoise(clipped, noiseSigma, clipNorm);

      setState(() => status = "Secure aggregation: a mascarar...");
      final maskedDelta = await applySecureAggregationMask(noised);

      final nonce = newNonce();

      setState(
        () =>
            status =
                "A enviar update (v$version, round=${roundId.substring(0, 8)})...",
      );
      final uri = Uri.parse("$serverUrl/update");
      final body = jsonEncode({
        "client_id": roundClientId,
        "base_version": version,
        "base_round_id": roundId,
        "nonce": nonce,
        "masked_delta": maskedDelta,
      });

      final resp = await http.post(
        uri,
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer $authToken",
        },
        body: body,
      );

      try {
        final j = jsonDecode(resp.body);
        if (resp.statusCode == 200 && j is Map && j["ok"] == true) {
          dpRounds += 1;
          dpEpsilon = _computeEpsilonGaussianRdp(
            noiseMultiplier: noiseSigma,
            rounds: dpRounds,
            delta: dpDelta,
          );
          setState(
            () =>
                status =
                    "Update OK ✅  | DP ε≈${dpEpsilon.toStringAsFixed(2)} (δ=$dpDelta, rounds=$dpRounds)\n${resp.body}",
          );
          await fetchEvaluation();
          return;
        }
      } catch (_) {}
      setState(() => status = "Update HTTP ${resp.statusCode}: ${resp.body}");
    } catch (e) {
      setState(() => status = "Erro: $e");
    }
  }

  Future<void> revealMasksForMissing(List<String> missing) async {
    if (missing.isEmpty) return;
    if (authToken.isEmpty) return;

    final clientsMap = await fetchClients();
    final masks = <String, List<double>>{};
    for (final mid in missing) {
      final otherPub = clientsMap[mid];
      if (otherPub == null) continue;
      final mask = await makePairwiseMask(otherId: mid, otherPubB64: otherPub);
      masks[mid] = mask;
    }

    final uri = Uri.parse("$serverUrl/reveal_masks");
    final body = jsonEncode({
      "client_id": roundClientId,
      "base_round_id": roundId,
      "masks": masks,
    });

    await http.post(
      uri,
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer $authToken",
      },
      body: body,
    );
  }

  Future<void> requestAggregate() async {
    setState(() => status = "A pedir agregação...");
    final uri = Uri.parse("$serverUrl/aggregate");
    try {
      final resp = await http.post(uri);
      setState(
        () => status = "Aggregate HTTP ${resp.statusCode}: ${resp.body}",
      );
    } catch (e) {
      setState(() => status = "Aggregate exception: $e");
    }
  }

  // ============================================================
  // UI
  // ============================================================

  @override
  Widget build(BuildContext context) {
    final probs = globalWeights.map(sigmoid).toList();
    final shortId =
        roundClientId.isEmpty ? "(sem id)" : roundClientId.substring(0, 8);

    return Scaffold(
      appBar: AppBar(
        title: const Text("Federated Temp (UUID + SecureAgg + DP)"),
      ),
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text("Server: $serverUrl"),
            Text("Client: $shortId"),
            Text("Token: ${authToken.isEmpty ? '(vazio)' : 'OK'}"),
            Text("Versão: v$version"),
            Text(
              "RoundId: ${roundId.isEmpty ? '(vazio)' : roundId.substring(0, 8)}",
            ),
            Text("RoundClients: ${roundClients.length}/$requiredClients"),
            const SizedBox(height: 8),

            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                ElevatedButton(
                  onPressed: register,
                  child: const Text("Registar"),
                ),
                ElevatedButton(
                  onPressed: fetchModel,
                  child: const Text("Buscar modelo"),
                ),
                ElevatedButton(
                  onPressed: trainDpSecureAndSend,
                  child: const Text("Treinar + DP + Secure + Enviar"),
                ),
                OutlinedButton(
                  onPressed: requestAggregate,
                  child: const Text("Agregar (server)"),
                ),
                TextButton(
                  onPressed: fetchStatus,
                  child: const Text("Ver status (server)"),
                ),
              ],
            ),

            const SizedBox(height: 10),

            if (metricsHistory.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                "Evolução (accuracy): ${metricsHistory.first.version} → ${metricsHistory.last.version}",
              ),
              const SizedBox(height: 6),
              SizedBox(
                height: 160,
                width: double.infinity,
                child: CustomPaint(
                  painter: MetricsChartPainter(metricsHistory),
                ),
              ),
              const SizedBox(height: 8),
            ],
            Text(status),
            const SizedBox(height: 10),

            Expanded(
              child: GridView.builder(
                gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
                  crossAxisCount: gridW,
                  crossAxisSpacing: 2,
                  mainAxisSpacing: 2,
                ),
                itemCount: modelSize,
                itemBuilder: (context, i) {
                  final p = probs[i];
                  final c =
                      Color.lerp(Colors.blue, Colors.red, p) ?? Colors.grey;
                  return Container(
                    alignment: Alignment.center,
                    color: c,
                    child: Text(
                      p.toStringAsFixed(2),
                      style: const TextStyle(fontSize: 10, color: Colors.white),
                    ),
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class MetricPoint {
  final int version;
  final double accuracy;
  final double logloss;
  MetricPoint({
    required this.version,
    required this.accuracy,
    required this.logloss,
  });

  static MetricPoint? fromJson(dynamic j) {
    if (j is! Map) return null;
    final v = j["version"];
    final a = j["accuracy"];
    final l = j["logloss"];
    if (v is! num || a is! num || l is! num) return null;
    return MetricPoint(
      version: v.toInt(),
      accuracy: a.toDouble(),
      logloss: l.toDouble(),
    );
  }
}

class MetricsChartPainter extends CustomPainter {
  final List<MetricPoint> data;
  MetricsChartPainter(this.data);

  @override
  void paint(Canvas canvas, Size size) {
    if (data.isEmpty) return;

    final pad = 10.0;
    final w = size.width - pad * 2;
    final h = size.height - pad * 2;

    // accuracy range [0,1]
    double minY = 0.0;
    double maxY = 1.0;

    final minV = data.first.version.toDouble();
    final maxV = data.last.version.toDouble();
    final dx = (maxV - minV) == 0 ? 1.0 : (maxV - minV);

    Offset mapPoint(MetricPoint p) {
      final x = (p.version.toDouble() - minV) / dx;
      final y = (p.accuracy - minY) / (maxY - minY);
      return Offset(pad + x * w, pad + (1 - y) * h);
    }

    final axisPaint =
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.0;

    // axes (border)
    canvas.drawRect(Rect.fromLTWH(pad, pad, w, h), axisPaint);

    // line
    final linePaint =
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.0;

    final path = Path();
    final first = mapPoint(data.first);
    path.moveTo(first.dx, first.dy);
    for (var i = 1; i < data.length; i++) {
      final pt = mapPoint(data[i]);
      path.lineTo(pt.dx, pt.dy);
    }
    canvas.drawPath(path, linePaint);

    // last point marker
    final last = mapPoint(data.last);
    canvas.drawCircle(last, 3.5, Paint()..style = PaintingStyle.fill);

    // labels (min/max)
    final tp = TextPainter(textDirection: TextDirection.ltr);
    tp.text = TextSpan(text: "0%", style: const TextStyle(fontSize: 10));
    tp.layout();
    tp.paint(canvas, Offset(2, pad + h - tp.height / 2));

    tp.text = TextSpan(text: "100%", style: const TextStyle(fontSize: 10));
    tp.layout();
    tp.paint(canvas, Offset(2, pad - tp.height / 2));
  }

  @override
  bool shouldRepaint(covariant MetricsChartPainter oldDelegate) {
    return oldDelegate.data.length != data.length ||
        (oldDelegate.data.isNotEmpty &&
            data.isNotEmpty &&
            oldDelegate.data.last.version != data.last.version);
  }
}
