package mx.uv.securevault.server.service;

import java.io.Console;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import mx.uv.securevault.dataaccess.connection.DatabaseConfiguration;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.dataaccess.repository.RevokedTokenRepository;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.authentication.UserIdentity;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.HmacSha256;

public final class JwtSessionSmokeTest
{
    private static final int KEY_BYTES = 32;
    private static final long OPERATOR_ID = 1L;
    private static final long LIFETIME_SECONDS = 900L;
    private static final String BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    private static final UserIdentity OPERATOR = new UserIdentity(OPERATOR_ID, Role.OPERATOR);

    public static void main(String[] args)
    {
        JwtSessionSmokeTest test = new JwtSessionSmokeTest();
        boolean success = test.verifyCryptography();
        if (success && args.length == 2 && System.console() != null)
        {
            success = test.verifyDatabase(System.console(), args);
        }
        else if (args.length != 0)
        {
            System.err.println("FAIL: indica los dos almacenes y utiliza una consola interactiva.");
            success = false;
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private boolean verifyCryptography()
    {
        boolean success = false;
        byte[] key = new byte[KEY_BYTES];
        byte[] otherKey = new byte[KEY_BYTES];
        SecureRandom random = new SecureRandom();
        random.nextBytes(key);
        random.nextBytes(otherKey);
        Instant issuedAt = Instant.parse("2026-01-01T00:00:00Z");
        Clock initialClock = Clock.fixed(issuedAt, ZoneOffset.UTC);
        Clock expiredClock = Clock.fixed(issuedAt.plusSeconds(LIFETIME_SECONDS), ZoneOffset.UTC);
        Clock earlierClock = Clock.fixed(issuedAt.minusSeconds(1), ZoneOffset.UTC);
        try (JwtTokenService tokens = new JwtTokenService(key, initialClock);
             JwtTokenService expired = new JwtTokenService(key, expiredClock);
             JwtTokenService earlier = new JwtTokenService(key, earlierClock);
             JwtTokenService differentKey = new JwtTokenService(otherKey, initialClock))
        {
            String token = tokens.issue(OPERATOR);
            String another = tokens.issue(OPERATOR);
            JwtClaims claims = tokens.verify(token);
            success = claims != null && claims.getIdentity().getId() == OPERATOR_ID
                && claims.getIdentity().getRole() == Role.OPERATOR
                && claims.getExpiresAtMs() == issuedAt.plusSeconds(LIFETIME_SECONDS).toEpochMilli()
                && !token.equals(another);
            if (success)
            {
                success = checkRejections(tokens, differentKey, token, key)
                    && expired.verify(token) == null && earlier.verify(token) == null;
            }
            if (success)
            {
                System.out.println("PASS: JWT válido, identidad, rol y jti independiente.");
                System.out.println("PASS: firma alterada, llave incorrecta, algoritmo y claims inválidos rechazados.");
                System.out.println("PASS: Base64URL no canónico, token expirado y emisión futura rechazados.");
            }
        }
        catch (GeneralSecurityException exception)
        {
            success = false;
            System.err.println("FAIL: error criptográfico durante la prueba JWT.");
        }
        finally
        {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(otherKey, (byte) 0);
        }
        if (!success)
        {
            System.err.println("FAIL: no se verificaron todos los escenarios JWT.");
        }
        return success;
    }

    private boolean checkRejections(JwtTokenService tokens, JwtTokenService differentKey,
                                    String token, byte[] key) throws GeneralSecurityException
    {
        String[] parts = token.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
        String alteredPayload = payload.replace("OPERATOR", "AUDITOR");
        String alteredToken = parts[0] + "." + encode(alteredPayload) + "." + parts[2];
        int signatureStart = token.lastIndexOf('.') + 1;
        int signatureIndex = BASE64_ALPHABET.indexOf(token.charAt(signatureStart));
        String alteredSignature = token.substring(0, signatureStart)
            + BASE64_ALPHABET.charAt(signatureIndex ^ 1) + token.substring(signatureStart + 1);
        String noAlgorithm = encode("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + parts[1] + ".";
        String invalidIssuer = resign(parts[0], payload.replace("\"iss\":\"SecureVault\"",
            "\"iss\":\"Other\""), key);
        String duplicateRole = resign(parts[0], payload.replace("\"role\":\"OPERATOR\"",
            "\"role\":\"OPERATOR\",\"role\":\"AUDITOR\""), key);
        String invalidAudience = resign(parts[0], payload.replace("SecureVault-Core", "Other-Core"), key);
        String invalidRole = resign(parts[0], payload.replace("OPERATOR", "ADMIN"), key);
        boolean rejected = tokens.verify(alteredToken) == null && tokens.verify(alteredSignature) == null
            && differentKey.verify(token) == null
            && tokens.verify(noAlgorithm) == null && tokens.verify(invalidIssuer) == null
            && tokens.verify(duplicateRole) == null && tokens.verify(invalidAudience) == null
            && tokens.verify(invalidRole) == null && tokens.verify(token + "=") == null
            && tokens.verify(nonCanonicalSignature(token)) == null && tokens.verify("invalid") == null;
        return rejected;
    }

    private String nonCanonicalSignature(String token)
    {
        int lastPosition = token.length() - 1;
        int index = BASE64_ALPHABET.indexOf(token.charAt(lastPosition));
        String altered = token.substring(0, lastPosition) + BASE64_ALPHABET.charAt(index + 1);
        return altered;
    }

    private String resign(String header, String payload, byte[] key) throws GeneralSecurityException
    {
        String input = header + "." + encode(payload);
        byte[] signature = new HmacSha256().generate(input.getBytes(StandardCharsets.US_ASCII), key).orElse(null);
        String token = null;
        if (signature != null)
        {
            token = input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
            Arrays.fill(signature, (byte) 0);
        }
        return token;
    }

    private String encode(String value)
    {
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
        return encoded;
    }

    private boolean verifyDatabase(Console console, String[] args)
    {
        boolean success = false;
        MySqlConnectionFactory configured = new DatabaseConfiguration().read(console, args[0]);
        if (configured != null)
        {
            try (MySqlConnectionFactory database = configured;
                 JwtTokenService tokens = JwtTokenService.read(console, Paths.get(args[1])))
            {
                SessionService sessions = new SessionService(tokens, new RevokedTokenRepository(database));
                success = checkPersistence(sessions);
            }
            catch (GeneralSecurityException exception)
            {
                System.err.println("FAIL: error criptográfico en la prueba de sesión.");
            }
            catch (CryptographyException exception)
            {
                System.err.println("FAIL: no fue posible cargar la llave JWT o calcular la huella.");
            }
            catch (PersistenceException exception)
            {
                System.err.println("FAIL: no fue posible verificar la revocación en MySQL.");
            }
            catch (InvalidPathException exception)
            {
                System.err.println("FAIL: ruta del almacén inválida.");
            }
        }
        return success;
    }

    private boolean checkPersistence(SessionService sessions)
        throws GeneralSecurityException, CryptographyException, PersistenceException
    {
        String token = sessions.issue(OPERATOR);
        String another = sessions.issue(OPERATOR);
        String wrongRole = sessions.issue(new UserIdentity(OPERATOR_ID, Role.AUDITOR));
        UserIdentity identity = sessions.validate(token);
        boolean valid = identity != null && identity.getId() == OPERATOR_ID
            && identity.getRole() == Role.OPERATOR && sessions.validate(wrongRole) == null;
        boolean revoked = sessions.revoke(token);
        boolean rejected = sessions.validate(token) == null && !sessions.revoke(token);
        boolean independent = sessions.validate(another) != null;
        boolean cleaned = sessions.revoke(another) && sessions.validate(another) == null;
        boolean success = valid && revoked && rejected && independent && cleaned;
        if (success)
        {
            System.out.println("PASS: cuenta activa y rol real comprobados mediante JDBC.");
            System.out.println("PASS: revocación persistida y token revocado rechazado.");
            System.out.println("PASS: sesión independiente válida y revocada al terminar la prueba.");
        }
        else
        {
            System.err.println("FAIL: no se verificaron todos los escenarios de sesión.");
        }
        return success;
    }
}
