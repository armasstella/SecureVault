package mx.uv.securevault.security.configuration;

import com.sun.jna.Platform;
import com.sun.jna.platform.win32.AccCtrl;
import com.sun.jna.platform.win32.Advapi32;
import com.sun.jna.platform.win32.Advapi32Util;
import com.sun.jna.platform.win32.Crypt32Util;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Kernel32Util;
import com.sun.jna.platform.win32.Win32Exception;
import com.sun.jna.platform.win32.WinCrypt;
import com.sun.jna.platform.win32.WinNT;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.logging.Logger;

public final class WindowsCredentialStore implements AutoCloseable
{
    private static final int MAX_ENCRYPTED_BYTES = 16 * 1024;
    private static final int MAX_PASSWORD_LENGTH = 1024;
    private static final int ACCESS_ALLOWED_ACE_HEADER_BYTES = 8;
    private static final Logger LOGGER = Logger.getLogger(WindowsCredentialStore.class.getName());

    public enum Profile
    {
        SERVER("identidad TLS", "cuenta MySQL securevault_app", "confianza MySQL", "llaves MFA, JWT y órdenes"),
        PROXY("identidad TLS", "confianza TLS del servidor", "identidad RSA de cifrado híbrido"),
        CLIENT("confianza TLS del proxy", "confianza RSA de cifrado híbrido");

        private final String[] passwordLabels;

        Profile(String... passwordLabels)
        {
            this.passwordLabels = passwordLabels;
        }

        String[] passwordLabels()
        {
            return passwordLabels.clone();
        }

        private String filename()
        {
            return name().toLowerCase(Locale.ROOT) + ".dpapi";
        }

        private byte[] entropy()
        {
            return ("SecureVault/startup/v1/" + name()).getBytes(StandardCharsets.US_ASCII);
        }
    }

    private final char[][] passwords;

    WindowsCredentialStore(char[][] passwords)
    {
        this.passwords = passwords;
    }

    public static Optional<WindowsCredentialStore> open(Profile profile)
    {
        return open(profile, credentialDirectory());
    }

    static Optional<WindowsCredentialStore> open(Profile profile, Path directory)
    {
        Optional<WindowsCredentialStore> credentials = Optional.empty();
        if (directory != null)
        {
            try
            {
                Path file = directory.resolve(profile.filename());
                if (Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)
                    && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
                {
                    Advapi32Util.Account account = currentAccount();
                    if (isRestricted(directory, account) && isRestricted(file, account))
                    {
                        credentials = readProfile(profile, file);
                    }
                }
            }
            catch (IOException exception)
            {
                credentials = Optional.empty();
            }
            catch (Win32Exception exception)
            {
                credentials = Optional.empty();
            }
            catch (SecurityException exception)
            {
                credentials = Optional.empty();
            }
            catch (LinkageError error)
            {
                credentials = Optional.empty();
            }
        }
        if (!credentials.isPresent())
        {
            LOGGER.severe("No se pudo cargar el perfil protegido " + profile.name()
                + ". Comprueba el aprovisionamiento, los permisos y la cuenta de Windows.");
        }

        return credentials;
    }

    public char[] password(int position)
    {
        return passwords[position];
    }

    @Override
    public void close()
    {
        clear(passwords);
    }

    static Path credentialDirectory()
    {
        Path directory = null;
        try
        {
            String localAppData = System.getenv("LOCALAPPDATA");
            if (Platform.isWindows() && localAppData != null && !localAppData.isEmpty())
            {
                Path profileDirectory = Paths.get(localAppData);
                if (profileDirectory.isAbsolute())
                {
                    directory = profileDirectory.resolve("SecureVault-credentials");
                }
            }
        }
        catch (InvalidPathException exception)
        {
            directory = null;
        }
        catch (SecurityException exception)
        {
            directory = null;
        }

        return directory;
    }

    static boolean isAbsent(Profile profile, Path directory)
    {
        return Files.notExists(directory.resolve(profile.filename()), LinkOption.NOFOLLOW_LINKS);
    }

    boolean save(Profile profile, Path directory, boolean replace) throws IOException
    {
        boolean saved = false;
        if (Platform.isWindows() && directory != null && validPasswords(profile, passwords))
        {
            Advapi32Util.Account account = currentAccount();
            if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS))
            {
                Files.createDirectory(directory);
                restrictDirectory(directory, account);
            }
            Path file = directory.resolve(profile.filename());
            if (Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS) && isRestricted(directory, account))
            {
                boolean absent = Files.notExists(file, LinkOption.NOFOLLOW_LINKS);
                if (absent || (replace && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && isRestricted(file, account)))
                {
                    saveEncrypted(profile, file, replace);
                    saved = true;
                }
            }
        }

        return saved;
    }

    private static void clear(char[][] passwords)
    {
        for (char[] password : passwords)
        {
            if (password != null)
            {
                Arrays.fill(password, '\0');
            }
        }
    }

    private static boolean validPasswords(Profile profile, char[][] passwords)
    {
        boolean valid = passwords.length == profile.passwordLabels.length;
        for (int index = 0; valid && index < passwords.length; index++)
        {
            char[] password = passwords[index];
            valid = password != null && password.length > 0 && password.length <= MAX_PASSWORD_LENGTH;
        }

        return valid;
    }

    private void saveEncrypted(Profile profile, Path file, boolean replace) throws IOException
    {
        byte[] plaintext = encode(passwords);
        byte[] ciphertext = null;
        Path pendingFile = null;
        try
        {
            ciphertext = Crypt32Util.cryptProtectData(plaintext, profile.entropy(),
                WinCrypt.CRYPTPROTECT_UI_FORBIDDEN, "", null);
            Arrays.fill(plaintext, (byte) 0);
            pendingFile = Files.createTempFile(file.getParent(), "profile-", ".tmp");
            if (!isRestricted(pendingFile, currentAccount()))
            {
                throw new IOException("Los permisos del archivo protegido no son válidos.");
            }
            Files.write(pendingFile, ciphertext);
            if (replace)
            {
                Files.move(pendingFile, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }
            else
            {
                Files.move(pendingFile, file);
            }
        }
        finally
        {
            Arrays.fill(plaintext, (byte) 0);
            if (ciphertext != null)
            {
                Arrays.fill(ciphertext, (byte) 0);
            }
            if (pendingFile != null)
            {
                Files.deleteIfExists(pendingFile);
            }
        }
    }

    private static Optional<WindowsCredentialStore> readProfile(Profile profile, Path file) throws IOException
    {
        Optional<WindowsCredentialStore> credentials = Optional.empty();
        byte[] ciphertext = new byte[MAX_ENCRYPTED_BYTES + 1];
        byte[] encryptedProfile = null;
        byte[] plaintext = null;
        try
        {
            int count = 0;
            int bytesRead;
            try (InputStream stream = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS))
            {
                bytesRead = stream.read(ciphertext);
                while (bytesRead > 0 && count + bytesRead < ciphertext.length)
                {
                    count += bytesRead;
                    bytesRead = stream.read(ciphertext, count, ciphertext.length - count);
                }
            }
            if (count > 0 && bytesRead == -1)
            {
                encryptedProfile = Arrays.copyOf(ciphertext, count);
                plaintext = Crypt32Util.cryptUnprotectData(encryptedProfile, profile.entropy(),
                    WinCrypt.CRYPTPROTECT_UI_FORBIDDEN, null);
                credentials = decode(profile, plaintext);
            }
        }
        finally
        {
            Arrays.fill(ciphertext, (byte) 0);
            if (encryptedProfile != null)
            {
                Arrays.fill(encryptedProfile, (byte) 0);
            }
            if (plaintext != null)
            {
                Arrays.fill(plaintext, (byte) 0);
            }
        }

        return credentials;
    }

    private static byte[] encode(char[][] passwords)
    {
        int size = passwords.length * Short.BYTES;
        for (char[] password : passwords)
        {
            size += password.length * Character.BYTES;
        }
        ByteBuffer serialized = ByteBuffer.allocate(size);
        for (char[] password : passwords)
        {
            serialized.putShort((short) password.length);
            for (char character : password)
            {
                serialized.putChar(character);
            }
        }

        return serialized.array();
    }

    private static Optional<WindowsCredentialStore> decode(Profile profile, byte[] plaintext)
    {
        char[][] passwords = new char[profile.passwordLabels.length][];
        ByteBuffer serialized = ByteBuffer.wrap(plaintext);
        Optional<WindowsCredentialStore> credentials = Optional.empty();
        boolean valid = true;
        try
        {
            for (int index = 0; valid && index < passwords.length; index++)
            {
                int length = 0;
                if (serialized.remaining() >= Short.BYTES)
                {
                    length = serialized.getShort();
                }
                valid = length > 0 && length <= MAX_PASSWORD_LENGTH
                    && serialized.remaining() >= length * Character.BYTES;
                if (valid)
                {
                    char[] password = new char[length];
                    passwords[index] = password;
                    for (int character = 0; character < length; character++)
                    {
                        password[character] = serialized.getChar();
                    }
                }
            }
            if (valid && !serialized.hasRemaining())
            {
                credentials = Optional.of(new WindowsCredentialStore(passwords));
            }
        }
        finally
        {
            if (!credentials.isPresent())
            {
                clear(passwords);
            }
        }

        return credentials;
    }

    private static Advapi32Util.Account currentAccount()
    {
        WinNT.HANDLEByReference token = new WinNT.HANDLEByReference();
        if (!Advapi32.INSTANCE.OpenProcessToken(Kernel32.INSTANCE.GetCurrentProcess(), WinNT.TOKEN_QUERY, token))
        {
            throw new Win32Exception(Kernel32.INSTANCE.GetLastError());
        }

        Advapi32Util.Account account;
        try
        {
            account = Advapi32Util.getTokenAccount(token.getValue());
        }
        finally
        {
            Kernel32Util.closeHandle(token.getValue());
        }

        return account;
    }

    private static void restrictDirectory(Path directory, Advapi32Util.Account account) throws IOException
    {
        int length = new WinNT.ACL().size() + ACCESS_ALLOWED_ACE_HEADER_BYTES + account.sid.length;
        WinNT.ACL accessList = new WinNT.ACL(length);
        WinNT.PSID owner = new WinNT.PSID(account.sid);
        int inherit = WinNT.OBJECT_INHERIT_ACE | WinNT.CONTAINER_INHERIT_ACE;
        if (!Advapi32.INSTANCE.InitializeAcl(accessList, length, WinNT.ACL_REVISION)
            || !Advapi32.INSTANCE.AddAccessAllowedAceEx(accessList, WinNT.ACL_REVISION,
                inherit, WinNT.FILE_ALL_ACCESS, owner))
        {
            throw new Win32Exception(Kernel32.INSTANCE.GetLastError());
        }

        int status = Advapi32.INSTANCE.SetNamedSecurityInfo(directory.toString(), AccCtrl.SE_OBJECT_TYPE.SE_FILE_OBJECT,
            WinNT.DACL_SECURITY_INFORMATION | WinNT.PROTECTED_DACL_SECURITY_INFORMATION
                | WinNT.OWNER_SECURITY_INFORMATION,
            owner.getPointer(), null, accessList.getPointer(), null);
        if (status != 0)
        {
            throw new Win32Exception(status);
        }
        if (!isRestricted(directory, account))
        {
            throw new IOException("No se pudo restringir el directorio de credenciales.");
        }
    }

    private static boolean isRestricted(Path path, Advapi32Util.Account account) throws IOException
    {
        AclFileAttributeView attributes = Files.getFileAttributeView(path, AclFileAttributeView.class,
            LinkOption.NOFOLLOW_LINKS);
        boolean restricted = false;
        if (attributes != null)
        {
            UserPrincipal principal = path.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(account.fqn);
            List<AclEntry> accessList = attributes.getAcl();
            restricted = attributes.getOwner().equals(principal) && accessList.size() == 1
                && accessList.get(0).type() == AclEntryType.ALLOW && accessList.get(0).principal().equals(principal);
        }

        return restricted;
    }
}
