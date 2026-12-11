package mx.uv.securevault.security.configuration;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Arrays;
import mx.uv.securevault.security.configuration.WindowsCredentialStore.Profile;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@EnabledOnOs(OS.WINDOWS)
class WindowsCredentialStoreTest
{
    private static final String SYNTHETIC_PASSWORD = "Fixture-SecureVault-42";
    private static final String HYBRID_PASSWORD = "Fixture-hybrid-ñ";

    @TempDir
    Path temporaryDirectory;

    @Test
    void protectsAndRecoversPasswordsAndClearsTheBorrowedArray() throws Exception
    {
        Path directory = temporaryDirectory.resolve("profiles");
        saveClient(directory);
        byte[] encrypted = Files.readAllBytes(directory.resolve("client.dpapi"));
        String binary = new String(encrypted, StandardCharsets.ISO_8859_1);
        assertFalse(binary.contains(new String(SYNTHETIC_PASSWORD.getBytes(StandardCharsets.UTF_8),
            StandardCharsets.ISO_8859_1)));
        assertFalse(binary.contains(new String(SYNTHETIC_PASSWORD.getBytes(StandardCharsets.UTF_16BE),
            StandardCharsets.ISO_8859_1)));

        char[] borrowedPassword;
        try (WindowsCredentialStore credentials = WindowsCredentialStore.open(Profile.CLIENT, directory).get())
        {
            borrowedPassword = credentials.password(0);
            assertArrayEquals(SYNTHETIC_PASSWORD.toCharArray(), borrowedPassword);
            assertArrayEquals(HYBRID_PASSWORD.toCharArray(), credentials.password(1));
        }
        assertArrayEquals(new char[SYNTHETIC_PASSWORD.length()], borrowedPassword);
    }

    @Test
    void rejectsMissingSubstitutedAndManipulatedProfiles() throws Exception
    {
        Path directory = temporaryDirectory.resolve("profiles");
        assertFalse(WindowsCredentialStore.open(Profile.CLIENT, directory).isPresent());
        saveClient(directory);
        Path original = directory.resolve("client.dpapi");
        Files.copy(original, directory.resolve("proxy.dpapi"));
        assertFalse(WindowsCredentialStore.open(Profile.PROXY, directory).isPresent());

        byte[] encrypted = Files.readAllBytes(original);
        encrypted[encrypted.length - 1] ^= 1;
        Files.write(original, encrypted);
        assertFalse(WindowsCredentialStore.open(Profile.CLIENT, directory).isPresent());
    }

    @Test
    void setupRejectsAnExistingInvalidProfileWithoutReplacingIt() throws Exception
    {
        Path directory = temporaryDirectory.resolve("profiles");
        saveClient(directory);
        Path profile = directory.resolve("client.dpapi");
        byte[] encrypted = Files.readAllBytes(profile);
        assertTrue(StartupCredentialSetupApplication.configure(Profile.CLIENT, directory, false));
        assertArrayEquals(encrypted, Files.readAllBytes(profile));

        byte[] invalidProfile = new byte[0];
        Files.write(profile, invalidProfile);
        assertFalse(StartupCredentialSetupApplication.configure(Profile.CLIENT, directory, false));
        assertArrayEquals(invalidProfile, Files.readAllBytes(profile));
    }

    @Test
    void retainsPkcs12IntegrityVerificationForRecoveredPasswords() throws Exception
    {
        Path directory = temporaryDirectory.resolve("profiles");
        Path trustStore = temporaryDirectory.resolve("test-trust.p12");
        char[] password = SYNTHETIC_PASSWORD.toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        try (OutputStream stream = Files.newOutputStream(trustStore))
        {
            store.store(stream, password);
        }
        finally
        {
            Arrays.fill(password, '\0');
        }
        saveClient(directory);
        try (WindowsCredentialStore credentials = WindowsCredentialStore.open(Profile.CLIENT, directory).get())
        {
            char[] recoveredPassword = credentials.password(0);
            assertEquals(0, new KeyStoreLoader().load(trustStore, recoveredPassword).size());
            recoveredPassword[0] = 'X';
            assertThrows(CryptographyException.class, () -> new KeyStoreLoader().load(trustStore, recoveredPassword));
        }
    }

    private void saveClient(Path directory) throws Exception
    {
        char[][] passwords = {SYNTHETIC_PASSWORD.toCharArray(), HYBRID_PASSWORD.toCharArray()};
        try (WindowsCredentialStore credentials = new WindowsCredentialStore(passwords))
        {
            assertTrue(credentials.save(Profile.CLIENT, directory, false));
        }
    }
}
