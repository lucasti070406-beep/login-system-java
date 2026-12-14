import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class App {
    private static final SecureRandom random = new SecureRandom();
    private static final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private static final Path file = Path.of("data", "users.properties");
    private static final Properties users = new Properties();
    private static final long timeout = Duration.ofMinutes(30).toMillis();
    private static final int iterations = 600_000;
    private static final String dummyHash = hash("dummy-password-not-a-real-account", new byte[16]);

    private static final Map<String, Attempt> attempts = new HashMap<>();
    private static final long WINDOW = 60_000;
    record Attempt(long until, int count) {}
    private static synchronized boolean allowAttempt(String key) {
        long now = System.currentTimeMillis();
        attempts.entrySet().removeIf(e -> e.getValue().until() <= now);
        Attempt a = attempts.get(key);
        if (a == null && attempts.size() >= 10000) return false;
        if (a != null && a.count() >= 5) return false;
        attempts.put(key, a == null ? new Attempt(now + WINDOW, 1) : new Attempt(a.until(), a.count() + 1));
        return true;
    }

    record Session(String email, String csrf, long expires) {}

    public static void main(String[] args) throws IOException {
        Files.createDirectories(file.getParent());
        if (Files.exists(file)) {
            try (var in = Files.newInputStream(file)) { users.load(in); }
        }
        int port = args.length == 0 ? 8080 : Integer.parseInt(args[0]);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", App::handle);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();
        System.out.println("Acesse http://127.0.0.1:" + port);
    }

    private static void handle(HttpExchange x) throws IOException {
        try {
            x.getResponseHeaders().set("Cache-Control", "no-store");
            x.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            x.getResponseHeaders().set("X-Frame-Options", "DENY");
            x.getResponseHeaders().set("Referrer-Policy", "no-referrer");
            x.getResponseHeaders().set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
            String path = x.getRequestURI().getPath();
            String method = x.getRequestMethod();
            if (method.equals("GET") && path.equals("/style.css")) {
                send(x, 200, Files.readString(Path.of("public", "style.css")), "text/css; charset=utf-8");
                return;
            }
            if (!Set.of("/", "/login", "/cadastro", "/painel", "/sair").contains(path)) {
                send(x, 404, "Página não encontrada.", "text/plain; charset=utf-8"); return;
            }
            String id = cookie(x);
            long now = System.currentTimeMillis();
            sessions.entrySet().removeIf(e -> e.getValue().expires() < now);
            Session session = id == null ? null : sessions.get(id);
            if (method.equals("GET")) {
                switch (path) {
                    case "/" -> redirect(x, session != null && session.email() != null ? "/painel" : "/login");
                    case "/login", "/cadastro" -> {
                        if (session != null && session.email() != null) { redirect(x, "/painel"); return; }
                        if (session == null) session = newSession(x, null);
                        boolean registered = "cadastro=ok".equals(x.getRequestURI().getQuery());
                        authPage(x, path.equals("/cadastro"), session, registered ? "Conta criada. Agora faça login." : "", registered, 200);
                    }
                    case "/painel" -> {
                        if (session == null || session.email() == null) { redirect(x, "/login"); return; }
                        String body = "<span class='tag'>ÁREA PROTEGIDA</span><h1>Bem-vindo!</h1><p>Você entrou como <strong>" + esc(session.email()) + "</strong>.</p>"
                            + "<div class='notice'>Sua sessão está ativa. Esta página só pode ser acessada após o login.</div>"
                            + "<form method='post' action='/sair'>" + csrf(session) + "<button>Sair da conta</button></form>";
                        page(x, 200, "Painel", body);
                    }
                    default -> send(x, 405, "Método não permitido.", "text/plain; charset=utf-8");
                }
                return;
            }
            if (!method.equals("POST") || !Set.of("/login", "/cadastro", "/sair").contains(path)) {
                send(x, 405, "Método não permitido.", "text/plain; charset=utf-8"); return;
            }
            Map<String, String> form = readForm(x);
            if (session == null || !session.csrf().equals(form.get("csrf"))) {
                page(x, 403, "Sessão inválida", "<h1>Sessão inválida</h1><p>Reabra a página e tente novamente.</p><a href='/login'>Voltar ao login</a>"); return;
            }
            if (path.equals("/sair")) {
                sessions.remove(id);
                x.getResponseHeaders().add("Set-Cookie", "SID=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
                redirect(x, "/login"); return;
            }
            if (session.email() != null) { redirect(x, "/painel"); return; }
            String email = form.getOrDefault("email", "").strip().toLowerCase(Locale.ROOT);
            String password = form.getOrDefault("password", "");
            boolean validEmail = email.length() <= 254 && email.matches("[^\\s@]+@[^\\s@]+\\.[^\\s@]+");
            String client = x.getRemoteAddress().getAddress().getHostAddress();
            if (!allowAttempt(path + ":" + client)) {
                x.getResponseHeaders().set("Retry-After", "60");
                authPage(x, path.equals("/cadastro"), session, "Muitas tentativas. Aguarde um minuto.", false, 429); return;
            }
            if (path.equals("/cadastro")) {
                if (!validEmail || password.length() < 8 || password.length() > 128) {
                    authPage(x, true, session, "Informe um e-mail válido e uma senha de 8 a 128 caracteres.", false, 400); return;
                }
                if (!password.equals(form.get("confirm"))) {
                    authPage(x, true, session, "As senhas não são iguais.", false, 400); return;
                }
                if (!register(email, password)) {
                    authPage(x, true, session, "Não foi possível criar a conta com esse e-mail.", false, 400); return;
                }
                redirect(x, "/login?cadastro=ok");
            } else {
                if (!validEmail || password.length() > 128 || !verify(email, password)) {
                    authPage(x, false, session, "E-mail ou senha incorretos.", false, 401); return;
                }
                sessions.remove(id);
                newSession(x, email);
                redirect(x, "/painel");
            }
        } catch (IllegalArgumentException e) {
            send(x, 400, "Requisição inválida.", "text/plain; charset=utf-8");
        } catch (Exception e) {
            System.err.println("Erro no servidor: " + e.getClass().getSimpleName());
            send(x, 500, "Erro interno.", "text/plain; charset=utf-8");
        } finally { x.close(); }
    }

    private static synchronized boolean register(String email, String password) throws IOException {
        if (users.containsKey(email)) return false;
        byte[] salt = new byte[16]; random.nextBytes(salt);
        users.setProperty(email, Base64.getEncoder().encodeToString(salt) + ":" + hash(password, salt));
        Path temp = Files.createTempFile(file.getParent(), "users", ".tmp");
        try {
            try (var out = Files.newOutputStream(temp)) { users.store(out, "Contas locais - hashes de senha"); }
            try { Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE); }
            catch (AtomicMoveNotSupportedException e) { Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING); }
        } catch (IOException e) { users.remove(email); throw e; }
        finally { Files.deleteIfExists(temp); }
        return true;
    }

    private static boolean verify(String email, String password) {
        String saved = users.getProperty(email);
        String[] parts = (saved == null ? Base64.getEncoder().encodeToString(new byte[16]) + ":" + dummyHash : saved).split(":", 2);
        String actual = hash(password, Base64.getDecoder().decode(parts[0]));
        boolean matches = MessageDigest.isEqual(actual.getBytes(StandardCharsets.US_ASCII), parts[1].getBytes(StandardCharsets.US_ASCII));
        return saved != null && matches;
    }

    private static String hash(String password, byte[] salt) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
        try { return Base64.getEncoder().encodeToString(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded()); }
        catch (GeneralSecurityException e) { throw new IllegalStateException(e); }
        finally { spec.clearPassword(); }
    }

    private static String token() {
        byte[] bytes = new byte[32]; random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
    private static Session newSession(HttpExchange x, String email) {
        String id = token();
        Session session = new Session(email, token(), System.currentTimeMillis() + timeout);
        sessions.put(id, session);
        x.getResponseHeaders().add("Set-Cookie", "SID=" + id + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=1800");
        return session;
    }
    private static String cookie(HttpExchange x) {
        for (String header : x.getRequestHeaders().getOrDefault("Cookie", List.of())) {
            for (String part : header.split(";")) {
                String p = part.strip(); if (p.startsWith("SID=")) return p.substring(4);
            }
        }
        return null;
    }
    private static Map<String, String> readForm(HttpExchange x) throws IOException {
        String type = x.getRequestHeaders().getFirst("Content-Type");
        if (type == null || !type.toLowerCase(Locale.ROOT).startsWith("application/x-www-form-urlencoded")) throw new IllegalArgumentException();
        byte[] bytes = x.getRequestBody().readNBytes(8193);
        if (bytes.length > 8192) throw new IllegalArgumentException();
        Map<String, String> result = new HashMap<>();
        for (String pair : new String(bytes, StandardCharsets.UTF_8).split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2) result.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        return result;
    }
    private static String csrf(Session s) { return "<input type='hidden' name='csrf' value='" + s.csrf() + "'>"; }
    private static String esc(String s) { return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;"); }
    private static void authPage(HttpExchange x, boolean signup, Session s, String message, boolean success, int status) throws IOException {
        String title = signup ? "Crie sua conta" : "Entre na sua conta";
        String body = "<span class='tag'>LOGIN JAVA</span><h1>" + title + "</h1><p>" + (signup ? "Preencha os campos para começar." : "Acesse sua área pessoal com segurança.") + "</p>";
        if (!message.isEmpty()) body += "<div role='status' class='" + (success ? "notice" : "error") + "'>" + esc(message) + "</div>";
        body += "<form method='post' action='" + (signup ? "/cadastro" : "/login") + "'>" + csrf(s)
            + "<label for='email'>E-mail</label><input id='email' name='email' type='email' autocomplete='username' maxlength='254' placeholder='voce@email.com' required>"
            + "<label for='password'>Senha</label><input id='password' name='password' type='password' autocomplete='" + (signup ? "new-password" : "current-password") + "' maxlength='128' " + (signup ? "minlength='8' " : "") + "required>";
        if (signup) body += "<label for='confirm'>Confirme a senha</label><input id='confirm' name='confirm' type='password' autocomplete='new-password' minlength='8' maxlength='128' required>";
        body += "<button>" + (signup ? "Criar conta" : "Entrar") + "</button></form><p class='bottom'>" + (signup ? "Já tem conta? <a href='/login'>Entrar</a>" : "Não tem conta? <a href='/cadastro'>Cadastre-se</a>") + "</p>";
        page(x, status, title, body);
    }
    private static void page(HttpExchange x, int status, String title, String body) throws IOException {
        send(x, status, "<!doctype html><html lang='pt-BR'><head><meta charset='UTF-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>" + title + " | Login Java</title><link rel='stylesheet' href='/style.css'></head><body><main><section class='card'>" + body + "</section><footer>Projeto de autenticação · Java</footer></main></body></html>", "text/html; charset=utf-8");
    }
    private static void redirect(HttpExchange x, String path) throws IOException { x.getResponseHeaders().set("Location", path); x.sendResponseHeaders(303, -1); }
    private static void send(HttpExchange x, int code, String body, String type) throws IOException {
        byte[] data = body.getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().set("Content-Type", type); x.sendResponseHeaders(code, data.length);
        try (var out = x.getResponseBody()) { out.write(data); }
    }
}
