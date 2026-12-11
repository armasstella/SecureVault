package mx.uv.securevault.security.configuration;

import com.sun.jna.platform.win32.Win32Exception;
import java.io.Console;
import java.io.IOException;
import java.nio.file.Path;
import java.util.EnumSet;
import mx.uv.securevault.security.configuration.WindowsCredentialStore.Profile;

public final class StartupCredentialSetupApplication
{
    private static final String REPLACE_OPTION = "--replace";

    private StartupCredentialSetupApplication()
    {
    }

    public static void main(String[] arguments)
    {
        boolean replace = arguments.length > 0 && REPLACE_OPTION.equals(arguments[0]);
        EnumSet<Profile> profiles = parseProfiles(arguments, replace);
        boolean success = !profiles.isEmpty();
        if (!success)
        {
            System.err.println("Indica uno o más perfiles: SERVER, PROXY o CLIENT. Para reemplazarlos, antepone --replace.");
        }
        for (Profile profile : profiles)
        {
            if (success)
            {
                success = configure(profile, WindowsCredentialStore.credentialDirectory(), replace);
            }
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private static EnumSet<Profile> parseProfiles(String[] arguments, boolean replace)
    {
        EnumSet<Profile> profiles = EnumSet.noneOf(Profile.class);
        int firstProfile = 0;
        if (replace)
        {
            firstProfile = 1;
        }
        boolean valid = true;
        for (int index = firstProfile; valid && index < arguments.length; index++)
        {
            Profile selected = null;
            for (Profile profile : Profile.values())
            {
                if (profile.name().equalsIgnoreCase(arguments[index]))
                {
                    selected = profile;
                }
            }
            valid = selected != null;
            if (valid)
            {
                profiles.add(selected);
            }
        }
        if (!valid)
        {
            profiles.clear();
        }

        return profiles;
    }

    static boolean configure(Profile profile, Path directory, boolean replace)
    {
        boolean saved = false;
        boolean existingProfile = false;
        try
        {
            if (directory != null)
            {
                existingProfile = !replace && !WindowsCredentialStore.isAbsent(profile, directory);
                if (existingProfile)
                {
                    try (WindowsCredentialStore credentials = WindowsCredentialStore.open(profile, directory).orElse(null))
                    {
                        saved = credentials != null;
                    }
                }
                else
                {
                    saved = capture(profile, directory, replace);
                }
            }
        }
        catch (IOException exception)
        {
            saved = false;
        }
        catch (Win32Exception exception)
        {
            saved = false;
        }
        catch (SecurityException exception)
        {
            saved = false;
        }
        catch (LinkageError error)
        {
            saved = false;
        }

        if (saved)
        {
            System.out.println("Perfil de arranque protegido: " + profile.name());
        }
        else if (existingProfile)
        {
            System.err.println("El perfil existente no se pudo validar: " + profile.name()
                + ". Comprueba sus permisos y la cuenta de Windows antes de usar --replace.");
        }
        else
        {
            System.err.println("No se guardó el perfil. Comprueba la captura, los permisos o si ya existe.");
        }

        return saved;
    }

    private static boolean capture(Profile profile, Path directory, boolean replace) throws IOException
    {
        String[] labels = profile.passwordLabels();
        char[][] passwords = new char[labels.length][];
        Console console = System.console();
        boolean complete = true;
        boolean saved = false;
        try (WindowsCredentialStore credentials = new WindowsCredentialStore(passwords))
        {
            for (int position = 0; complete && position < labels.length; position++)
            {
                passwords[position] = PasswordReader.read(console, "Contraseña de " + labels[position] + ": ");
                complete = passwords[position] != null && passwords[position].length > 0;
            }
            if (complete)
            {
                saved = credentials.save(profile, directory, replace);
            }
        }

        return saved;
    }
}
