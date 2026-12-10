package mx.uv.securevault.client.service;

import java.net.InetSocketAddress;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import javax.net.ssl.SSLContext;
import mx.uv.securevault.client.communication.SecureClient;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;

public final class AuthenticationServiceTest
{
    private static final int RSA_KEY_BITS = 2048;
    private static final int TEST_PORT = 1;
    private static SecureClient client;
    private AuthenticationService authentication;

    @BeforeAll
    static void setUpClient() throws NoSuchAlgorithmException
    {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(RSA_KEY_BITS);
        PublicKey key = generator.generateKeyPair().getPublic();
        client = new SecureClient(SSLContext.getDefault(), key, new InetSocketAddress("localhost", TEST_PORT));
    }

    @BeforeEach
    void setUp()
    {
        authentication = new AuthenticationService(client);
    }

    @Test
    void testLoginWithInvalidUsername()
    {
        ReadOnceSecret password = new ReadOnceSecret(new char[] {'t', 'e', 's', 't'});
        ResultCode status = authentication.login("Invalid User", password);
        assertEquals(ResultCode.INVALID_REQUEST, status);
        assertEquals(0, password.readOnce().length);
        assertFalse(authentication.hasSession());
    }

    @Test
    void testVerifyMfaWithoutChallenge()
    {
        ReadOnceSecret code = new ReadOnceSecret(new char[] {'1', '2', '3', '4', '5', '6'});
        ResultCode status = authentication.verifyMfa(code);
        assertEquals(ResultCode.AUTHENTICATION_FAILED, status);
        assertEquals(0, code.readOnce().length);
        assertNull(authentication.getRole());
    }

    @Test
    void testCheckSessionWithoutToken()
    {
        assertEquals(ResultCode.INVALID_TOKEN, authentication.checkSession());
        assertFalse(authentication.hasSession());
    }

    @Test
    void testLogoutWithoutSession()
    {
        assertEquals(ResultCode.INVALID_TOKEN, authentication.logout());
        assertFalse(authentication.hasSession());
        assertNull(authentication.getRole());
    }
}
