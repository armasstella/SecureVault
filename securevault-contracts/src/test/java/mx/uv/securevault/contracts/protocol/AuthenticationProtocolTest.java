package mx.uv.securevault.contracts.protocol;

import java.util.Arrays;
import java.util.UUID;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuthenticationProtocolTest
{
    private static final int CODE_OFFSET = 2;
    private static final byte UNKNOWN_CODE = (byte) 255;
    private final AuthenticationProtocol protocol = new AuthenticationProtocol();
    private final MessageCodec codec = new MessageCodec();

    @Test
    void loginShouldPreserveUsernameAndPassword()
    {
        char[] password = {'A', 'ñ', ' ', '\'', '\ud83d', '\ude00'};
        byte[] payload = protocol.loginPayload("operator", password);
        assertNotNull(payload);
        assertEquals("operator", protocol.loginUsername(payload));
        char[] decoded = protocol.loginPassword(payload);
        assertArrayEquals(password, decoded);
        Arrays.fill(password, '\0');
        Arrays.fill(decoded, '\0');
        Arrays.fill(payload, (byte) 0);
    }

    @Test
    void loginShouldRejectMalformedPayload()
    {
        assertNull(protocol.loginUsername(new byte[] {32, 65}));
        assertNull(protocol.loginPassword(new byte[] {3, 97, 98, 99, 1}));
        assertNull(protocol.loginPayload("OPERATOR", new char[] {'a'}));
    }

    @Test
    void mfaShouldPreserveChallengeAndCode()
    {
        UUID challenge = UUID.randomUUID();
        char[] code = {'0', '1', '2', '3', '4', '5'};
        byte[] payload = protocol.mfaPayload(protocol.challengePayload(challenge), code);
        assertNotNull(payload);
        assertEquals(challenge, protocol.mfaChallenge(payload));
        assertArrayEquals(code, protocol.mfaCode(payload));
        Arrays.fill(code, '\0');
        Arrays.fill(payload, (byte) 0);
    }

    @Test
    void mfaShouldRejectMalformedPayload()
    {
        assertNull(protocol.mfaChallenge(new byte[1]));
        assertNull(protocol.mfaPayload(new byte[AuthenticationProtocol.CHALLENGE_BYTES], new char[] {'1'}));
    }

    @Test
    void protectedPayloadShouldPreserveTokenAndRejectInvalidToken()
    {
        String token = "header.payload.signature";
        byte[] payload = protocol.protectedPayload(token, new byte[0]);
        assertNotNull(payload);
        assertEquals(token, protocol.readToken(payload));
        assertTrue(protocol.hasOnlyToken(payload, token));
        assertNull(protocol.readToken(new byte[] {127, 127}));
        assertNull(protocol.protectedPayload("invalid token", new byte[0]));
        Arrays.fill(payload, (byte) 0);
    }

    @Test
    void requestCodesShouldRoundTrip()
    {
        for (RequestType type : RequestType.values())
        {
            assertEquals(type, RequestType.fromCode(type.getCode()));
            byte[] encoded = codec.encodeRequest(type, new byte[0]);
            assertEquals(type, codec.decodeRequest(encoded).getCode());
        }
    }

    @Test
    void responseCodesShouldRoundTrip()
    {
        for (ResultCode code : ResultCode.values())
        {
            assertEquals(code, ResultCode.fromCode(code.getCode()));
            byte[] encoded = codec.encodeResponse(code, new byte[0]);
            assertEquals(code, codec.decodeResponse(encoded).getCode());
        }
    }

    @Test
    void codecShouldRejectUnknownCodes()
    {
        assertNull(RequestType.fromCode(Byte.toUnsignedInt(UNKNOWN_CODE)));
        assertNull(ResultCode.fromCode(Byte.toUnsignedInt(UNKNOWN_CODE)));
        byte[] request = codec.encodeRequest(RequestType.LOGIN, new byte[0]);
        request[CODE_OFFSET] = UNKNOWN_CODE;
        byte[] response = codec.encodeResponse(ResultCode.SUCCESS, new byte[0]);
        response[CODE_OFFSET] = UNKNOWN_CODE;
        assertNull(codec.decodeRequest(request));
        assertNull(codec.decodeResponse(response));
    }
}
