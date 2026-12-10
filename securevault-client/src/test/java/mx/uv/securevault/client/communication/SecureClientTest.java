package mx.uv.securevault.client.communication;

import java.net.InetSocketAddress;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.net.ssl.SSLContext;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class SecureClientTest
{
    private static final int RSA_KEY_BITS = 2048;
    private static final int UNAVAILABLE_PORT = 0;
    private static final String LOOPBACK = "127.0.0.1";
    private static SSLContext context;
    private static PublicKey publicKey;
    private SecureClient client;

    @BeforeAll
    static void prepareCryptography() throws GeneralSecurityException
    {
        context = SSLContext.getInstance("TLSv1.2");
        context.init(null, null, null);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS);
        publicKey = generator.generateKeyPair().getPublic();
    }

    @BeforeEach
    void setUp()
    {
        client = new SecureClient(context, publicKey, new InetSocketAddress(LOOPBACK, UNAVAILABLE_PORT));
    }

    @Test
    void loginShouldRejectInvalidUsernameAndConsumePassword()
    {
        char[] password = {'p', 'a', 's', 's'};
        ReadOnceSecret secret = new ReadOnceSecret(password);

        assertNull(client.login("OPERATOR", secret));
        assertArrayEquals(new char[0], secret.readOnce());
        assertArrayEquals(new char[password.length], password);
    }

    @Test
    void verifyMfaShouldRejectNonNumericCodeAndConsumeSecret()
    {
        byte[] challenge = new byte[AuthenticationProtocol.CHALLENGE_BYTES];
        ReadOnceSecret code = new ReadOnceSecret(new char[] {'1', '2', '3', '4', '5', 'a'});

        assertNull(client.verifyMfa(challenge, code));
        assertArrayEquals(new char[0], code.readOnce());
    }

    @Test
    void protectedRequestShouldRejectMalformedTokenAndClearBody()
    {
        byte[] body = {1, 2, 3};

        assertNull(client.protectedRequest(RequestType.SESSION_STATUS, "invalid token", body));
        assertArrayEquals(new byte[body.length], body);
    }

    @Test
    void exchangeShouldClearPayloadWhenConnectionFails()
    {
        byte[] payload = {1, 2, 3};

        assertNull(client.exchange(RequestType.LOGIN, payload));
        assertArrayEquals(new byte[payload.length], payload);
    }
}
