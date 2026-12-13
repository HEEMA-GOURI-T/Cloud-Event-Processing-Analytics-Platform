import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.ThreadLocalRandom;

/**
 * EventPulse Nexus: local event intelligence platform (Java 17+, no libraries).
 *
 *   java EventPulseNexus.java                                   start the server
 *   java EventPulseNexus.java simulate midnight_cascade         send demo events
 *   java EventPulseNexus.java simulate traffic_spike 300
 *   java EventPulseNexus.java test                              run self-tests
 */
public class EventPulseNexus {
    static final int PORT = 8000;
    static final String BASE = "http://127.0.0.1:" + PORT;

    public static void main(String[] args) throws Exception {
        if (args.length == 0) new Server(new Engine(), Path.of("events.jsonl")).start();
        else if (args[0].equals("simulate"))
            Simulator.run(args.length > 1 ? args[1] : "midnight_cascade",
                          args.length > 2 ? Integer.parseInt(args[2]) : 100);
        else if (args[0].equals("test")) selfTest();
        else System.out.println("Usage: [simulate <scenario> [count] | test]");
    }

    // ---------------- Model ----------------
    record Event(String id, String type, Instant time, String tenant, String user, String service,
                 String severity, String category, String country, Map<?, ?> payload) {

        static Event from(Map<?, ?> m) {
            String severity = text(m, "severity", "INFO").toUpperCase(Locale.ROOT);
            if (!Engine.BASE_RISK.containsKey(severity))
                throw new IllegalArgumentException("unknown severity: " + severity);
            Object p = m.get("payload");
            return new Event(required(m, "event_id"), required(m, "event_type"),
                    OffsetDateTime.parse(required(m, "timestamp")).toInstant(),
                    text(m, "tenant_id", "demo"), text(m, "user_id", "unknown"),
                    text(m, "service", "unknown"), severity, text(m, "category", "application"),
                    text(m, "country", "unknown"), p instanceof Map<?, ?> map ? map : Map.of());
        }

        static String text(Map<?, ?> m, String key, String fallback) {
            Object v = m.get(key);
            return v == null ? fallback : v.toString();
        }

        static String required(Map<?, ?> m, String key) {
            String v = text(m, key, "");
            if (v.isBlank()) throw new IllegalArgumentException("missing field: " + key);
            return v;
        }

        double number(String key) {
            return payload.get(key) instanceof Number n ? n.doubleValue() : 0;
        }
    }

    // ---------------- Scoring and correlation ----------------
    static class Engine {
        static final Map<String, Integer> BASE_RISK =
                Map.of("INFO", 5, "LOW", 15, "MEDIUM", 35, "HIGH", 60, "CRITICAL", 80);
        static final Set<String> ATTACK_STAGES = Set.of("failed_login", "successful_login",
                "new_device", "privilege_escalation", "sensitive_resource_access", "data_exfiltration");
        static final Duration WINDOW = Duration.ofMinutes(30);

        private final Set<String> ids = new HashSet<>();
        private final Map<String, String> homeCountry = new HashMap<>();
        private final Map<String, List<Event>> attackTrail = new HashMap<>();
        private final Map<String, Map<String, Object>> incidents = new LinkedHashMap<>();
        private final Deque<Map<String, Object>> recent = new ArrayDeque<>();
        private int total, highRisk;

        /** Returns the scored event, or null if this event_id was already processed. */
        synchronized Map<String, Object> process(Event e) {
            if (!ids.add(e.id())) return null;
            List<String> reasons = new ArrayList<>();
            int anomaly = 0;

            // Assumption: the first country seen for a user is their usual one.
            String key = e.tenant() + "/" + e.user();
            String home = homeCountry.putIfAbsent(key, e.country());
            if (home != null && !home.equals(e.country())) {
                anomaly += 20;
                reasons.add("country " + e.country() + " differs from usual " + home);
            }
            if (e.type().equals("failed_login") && e.number("count") >= 10) {
                anomaly += 15;
                reasons.add("many failed logins");
            }
            if (e.number("rate") > 3000) {
                anomaly += 25;
                reasons.add("request rate above 3000");
            }
            if (e.number("bytes") > 100_000_000) {
                anomaly += 20;
                reasons.add("large data transfer");
            }
            int risk = Math.min(100, BASE_RISK.get(e.severity()) + anomaly);
            reasons.add(0, "severity " + e.severity());

            total++;
            if (risk >= 60) highRisk++;
            correlate(e, key);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("event_id", e.id());
            out.put("event_type", e.type());
            out.put("user_id", e.user());
            out.put("service", e.service());
            out.put("risk_score", risk);
            out.put("anomaly_score", Math.min(100, anomaly));
            out.put("reasons", reasons);
            recent.addFirst(out);
            if (recent.size() > 100) recent.removeLast();
            return out;
        }

        /** Three or more distinct attack stages by one user within 30 minutes form an incident. */
        private void correlate(Event e, String key) {
            if (!ATTACK_STAGES.contains(e.type())) return;
            List<Event> trail = attackTrail.computeIfAbsent(key, k -> new ArrayList<>());
            trail.add(e);
            trail.removeIf(old -> Duration.between(old.time(), e.time()).compareTo(WINDOW) > 0);
            // Ordinary logins alone are not an attack: require a security-category event.
            List<String> stages = trail.stream().filter(x -> x.category().equals("security"))
                    .map(Event::type).distinct().toList();
            if (stages.size() < 3) return;
            Map<String, Object> incident = new LinkedHashMap<>();
            incident.put("user", key);
            incident.put("stages", stages);
            incident.put("severity", stages.contains("data_exfiltration") ? "CRITICAL" : "HIGH");
            incident.put("updated", e.time().toString());
            incidents.put(key, incident);
        }

        synchronized Map<String, Object> snapshot() {
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("total_events", total);
            s.put("high_risk_events", highRisk);
            s.put("incidents", new ArrayList<>(incidents.values()));
            s.put("recent_events", recent.stream().limit(20).toList());
            return s;
        }
    }

    // ---------------- HTTP server ----------------
    static class Server {
        private final Engine engine;
        private final Path store;

        Server(Engine engine, Path store) {
            this.engine = engine;
            this.store = store;
        }

        void start() throws IOException {
            replay();
            HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", PORT), 0);
            http.createContext("/", this::handle);
            http.start();
            System.out.println("EventPulse Nexus running at " + BASE);
        }

        private void replay() throws IOException {
            if (!Files.exists(store)) return;
            for (String line : Files.readAllLines(store)) {
                try {
                    engine.process(Event.from((Map<?, ?>) Json.parse(line)));
                } catch (RuntimeException ex) {
                    System.err.println("Skipped bad stored line: " + ex.getMessage());
                }
            }
        }

        private void handle(HttpExchange x) throws IOException {
            try (x) {
                String path = x.getRequestURI().getPath();
                String method = x.getRequestMethod();
                if (method.equals("POST") && path.equals("/api/v1/events")) ingest(x);
                else if (method.equals("GET") && path.equals("/api/v1/stats"))
                    reply(x, 200, "application/json", Json.write(engine.snapshot()));
                else if (method.equals("GET") && path.equals("/"))
                    reply(x, 200, "text/html", DASHBOARD);
                else reply(x, 404, "application/json", Json.write(Map.of("error", "not found")));
            }
        }

        private void ingest(HttpExchange x) throws IOException {
            byte[] body = x.getRequestBody().readNBytes(65_537);
            if (body.length > 65_536) {
                reply(x, 413, "application/json", Json.write(Map.of("error", "body too large")));
                return;
            }
            try {
                Object parsed = Json.parse(new String(body, StandardCharsets.UTF_8));
                if (!(parsed instanceof Map<?, ?> map))
                    throw new IllegalArgumentException("body must be a JSON object");
                Map<String, Object> result = engine.process(Event.from(map));
                if (result == null) {
                    reply(x, 409, "application/json", Json.write(Map.of("error", "duplicate event_id")));
                    return;
                }
                synchronized (store) {
                    Files.writeString(store, Json.write(map) + "\n",
                            StandardOpenOption.CREATE, StandardOpenOption.APPEND);
                }
                reply(x, 201, "application/json", Json.write(result));
            } catch (IllegalArgumentException | DateTimeException ex) {
                reply(x, 400, "application/json", Json.write(Map.of("error", String.valueOf(ex.getMessage()))));
            }
        }

        private void reply(HttpExchange x, int status, String type, String body) throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            x.getResponseHeaders().set("Content-Type", type + "; charset=utf-8");
            x.sendResponseHeaders(status, bytes.length);
            x.getResponseBody().write(bytes);
        }
    }

    static final String DASHBOARD = """
        <!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
        <title>EventPulse Nexus</title>
        <style>
        :root{color-scheme:light dark}
        body{font-family:system-ui,sans-serif;max-width:60rem;margin:auto;padding:1rem}
        table{width:100%;border-collapse:collapse}
        td,th{text-align:left;padding:.4rem;border-bottom:1px solid #8886}
        li{margin:.4rem 0;color:#d33}
        </style>
        <h1>EventPulse Nexus</h1><p id="summary">Loading</p>
        <h2>Incidents</h2><ul id="incidents"></ul>
        <h2>Recent events</h2>
        <table><thead><tr><th>Event<th>User<th>Risk<th>Why</tr></thead><tbody id="events"></tbody></table>
        <script>
        const el=(tag,text)=>{const n=document.createElement(tag);n.textContent=text;return n};
        async function load(){
          const d=await (await fetch('/api/v1/stats')).json();
          summary.textContent=d.total_events+' events, '+d.high_risk_events+' high risk';
          incidents.replaceChildren(...d.incidents.map(i=>el('li',i.severity+': '+i.user+' ('+i.stages.join(', ')+')')));
          events.replaceChildren(...d.recent_events.map(e=>{const r=el('tr','');
            r.append(el('td',e.event_type),el('td',e.user_id),el('td',e.risk_score),el('td',e.reasons.join('; ')));return r}));
        }
        load();setInterval(load,2000);
        </script>
        """;

    // ---------------- Simulator ----------------
    static class Simulator {
        static final HttpClient CLIENT = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(5)).build();

        static Map<String, Object> event(String type, Instant time, String service, String severity,
                                         String category, String country, Map<String, Object> payload) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("event_id", UUID.randomUUID().toString());
            m.put("event_type", type);
            m.put("timestamp", time.toString());
            m.put("source", "event-simulator");
            m.put("source_type", "synthetic");
            m.put("tenant_id", "demo");
            m.put("user_id", "u-001");
            m.put("service", service);
            m.put("severity", severity);
            m.put("category", category);
            m.put("country", country);
            m.put("payload", payload);
            return m;
        }

        static String send(Map<String, Object> e) throws IOException, InterruptedException {
            HttpRequest req = HttpRequest.newBuilder(URI.create(BASE + "/api/v1/events"))
                    .timeout(Duration.ofSeconds(5)).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.write(e))).build();
            HttpResponse<String> res = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() >= 300) throw new IOException("HTTP " + res.statusCode() + " " + res.body());
            return res.body();
        }

        static List<Map<String, Object>> cascade() {
            Instant t = Instant.now().minus(Duration.ofMinutes(5));
            String s = "checkout-api", c = "security";
            return List.of(
                event("failed_login", t, s, "HIGH", c, "India", Map.of("count", 14)),
                event("successful_login", t.plusSeconds(8), s, "MEDIUM", c, "Brazil", Map.of()),
                event("new_device", t.plusSeconds(16), s, "HIGH", c, "Brazil", Map.of()),
                event("privilege_escalation", t.plusSeconds(24), s, "CRITICAL", c, "India", Map.of()),
                event("sensitive_resource_access", t.plusSeconds(32), s, "HIGH", c, "India", Map.of()),
                event("data_exfiltration", t.plusSeconds(40), s, "CRITICAL", c, "India",
                      Map.of("bytes", 780_000_000)));
        }

        static void run(String scenario, int count) throws Exception {
            if (scenario.equals("midnight_cascade")) {
                for (var e : cascade()) {
                    System.out.println(e.get("event_type") + " " + send(e));
                    Thread.sleep(400);
                }
                return;
            }
            if (!Set.of("normal_day", "traffic_spike", "payment_failure_spike").contains(scenario)) {
                System.out.println("Unknown scenario: " + scenario);
                return;
            }
            var r = ThreadLocalRandom.current();
            String[] normal = {"api_request", "order_created", "successful_login", "payment_created"};
            for (int i = 0; i < count; i++) {
                Instant now = Instant.now();
                send(switch (scenario) {
                    case "normal_day" -> event(normal[r.nextInt(normal.length)], now, "checkout-api",
                            "INFO", "application", "India", Map.of("rate", r.nextInt(300, 651)));
                    case "traffic_spike" -> event("api_request", now, "gateway",
                            "HIGH", "application", "India", Map.of("rate", r.nextInt(4000, 12001)));
                    default -> event("payment_failed", now, "payments",
                            "HIGH", "application", "India", Map.of("count", r.nextInt(30, 81)));
                });
            }
            System.out.println("sent " + count + " events");
        }
    }

    // ---------------- Minimal JSON ----------------
    static class Json {
        private final String s;
        private int i, depth;

        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            Json j = new Json(text);
            Object v = j.value();
            j.space();
            if (j.i != j.s.length()) throw new IllegalArgumentException("unexpected text after JSON");
            return v;
        }

        private void space() {
            while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        }

        private char peek() {
            space();
            if (i >= s.length()) throw new IllegalArgumentException("incomplete JSON");
            return s.charAt(i);
        }

        private boolean take(char c) {
            if (peek() != c) return false;
            i++;
            return true;
        }

        private void expect(char c) {
            if (!take(c)) throw new IllegalArgumentException("expected " + c + " at position " + i);
        }

        private Object value() {
            char c = peek();
            if (c == '"') return string();
            if (c == '{' || c == '[') {
                if (++depth > 32) throw new IllegalArgumentException("JSON nested too deeply");
                Object v = c == '{' ? object() : array();
                depth--;
                return v;
            }
            for (String word : new String[]{"true", "false", "null"}) {
                if (s.startsWith(word, i)) {
                    i += word.length();
                    return word.equals("null") ? null : Boolean.valueOf(word);
                }
            }
            int start = i;
            while (i < s.length() && "+-.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
            return Double.valueOf(s.substring(start, i)); // NumberFormatException -> 400
        }

        private Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            expect('{');
            if (take('}')) return m;
            do {
                if (peek() != '"') throw new IllegalArgumentException("object key must be a string");
                String k = string();
                expect(':');
                m.put(k, value());
            } while (take(','));
            expect('}');
            return m;
        }

        private List<Object> array() {
            List<Object> list = new ArrayList<>();
            expect('[');
            if (take(']')) return list;
            do list.add(value()); while (take(','));
            expect(']');
            return list;
        }

        private String string() {
            expect('"');
            StringBuilder b = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                if (i >= s.length()) break;
                char e = s.charAt(i++);
                switch (e) {
                    case 'n' -> b.append('\n');
                    case 't' -> b.append('\t');
                    case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'u' -> {
                        if (i + 4 > s.length()) throw new IllegalArgumentException("bad unicode escape");
                        b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                    }
                    default -> b.append(e);
                }
            }
            throw new IllegalArgumentException("unterminated string");
        }

        static String write(Object v) {
            if (v == null) return "null";
            if (v instanceof Number || v instanceof Boolean) return v.toString();
            if (v instanceof Map<?, ?> m) {
                StringJoiner j = new StringJoiner(",", "{", "}");
                m.forEach((k, val) -> j.add(write(k.toString()) + ":" + write(val)));
                return j.toString();
            }
            if (v instanceof Collection<?> c) {
                StringJoiner j = new StringJoiner(",", "[", "]");
                c.forEach(item -> j.add(write(item)));
                return j.toString();
            }
            StringBuilder b = new StringBuilder("\"");
            for (char c : v.toString().toCharArray()) {
                if (c == '"' || c == '\\') b.append('\\').append(c);
                else if (c < 32) b.append(String.format("\\u%04x", (int) c));
                else b.append(c);
            }
            return b.append('"').toString();
        }
    }

    // ---------------- Self-tests ----------------
    static void selfTest() {
        Engine engine = new Engine();
        var events = Simulator.cascade();
        for (var m : events) engine.process(Event.from((Map<?, ?>) Json.parse(Json.write(m))));
        check(((List<?>) engine.snapshot().get("incidents")).size() == 1, "cascade creates one incident");
        check(engine.process(Event.from(events.get(0))) == null, "duplicate is rejected");
        boolean rejected = false;
        try { Event.from(Map.of()); } catch (IllegalArgumentException ex) { rejected = true; }
        check(rejected, "missing fields are rejected");
        System.out.println("All tests passed");
    }

    static void check(boolean ok, String name) {
        if (!ok) throw new AssertionError("FAILED: " + name);
        System.out.println("ok - " + name);
    }
}
