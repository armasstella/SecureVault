package mx.uv.securevault.security.authentication;

import mx.uv.securevault.security.exceptions.CryptographyException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PasswordHasherTest
{
    private static final String REFERENCE_HASH = "$argon2id$v=19$m=19456,t=2,p=1$"
        + "MDEyMzQ1Njc4OWFiY2RlZg$8w1E5CB3JMEJwrBxRJOKO0bLhLO1raigM9PipX0Kgnw";

    private final PasswordHasher passwordHasher = new PasswordHasher();

    @Test
    void hashShouldVerifyCorrectPasswordAndClearInputs() throws CryptographyException
    {
        char[] password = "Prueba-ñ-123".toCharArray();
        String storedHash = passwordHasher.hash(password);
        assertNotNull(storedHash);
        assertArrayEquals(new char[password.length], password);

        char[] candidate = "Prueba-ñ-123".toCharArray();
        assertTrue(passwordHasher.verify(candidate, storedHash));
        assertArrayEquals(new char[candidate.length], candidate);
    }

    @Test
    void verifyShouldRejectIncorrectPassword() throws CryptographyException
    {
        char[] candidate = "Incorrecta-123".toCharArray();
        assertFalse(passwordHasher.verify(candidate, REFERENCE_HASH));
        assertArrayEquals(new char[candidate.length], candidate);
    }

    @Test
    void hashShouldGenerateDifferentSalts() throws CryptographyException
    {
        String first = passwordHasher.hash("Prueba-ñ-123".toCharArray());
        String second = passwordHasher.hash("Prueba-ñ-123".toCharArray());
        assertNotNull(first);
        assertNotNull(second);
        assertNotEquals(first, second);
    }

    @Test
    void verifyShouldRejectMalformedHashAndInvalidInput() throws CryptographyException
    {
        char[] candidate = "Prueba-ñ-123".toCharArray();
        assertThrows(CryptographyException.class,
            () -> passwordHasher.verify(candidate, REFERENCE_HASH.replace("m=19456", "m=99999999")));
        assertArrayEquals(new char[candidate.length], candidate);
        char[] missingHashCandidate = "Prueba-ñ-123".toCharArray();
        assertThrows(CryptographyException.class, () -> passwordHasher.verify(missingHashCandidate, null));
        assertArrayEquals(new char[missingHashCandidate.length], missingHashCandidate);
        assertNull(passwordHasher.hash(null));
        assertNull(passwordHasher.hash(new char[0]));
        assertNull(passwordHasher.hash(new char[]{'\uD800'}));
    }

    @Test
    void verifyShouldAcceptReferenceHash() throws CryptographyException
    {
        assertTrue(passwordHasher.verify("Prueba-ñ-123".toCharArray(), REFERENCE_HASH));
    }
}
