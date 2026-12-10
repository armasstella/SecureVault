package mx.uv.securevault.client.service;

import java.nio.file.Path;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;

public final class DecisionCredentials implements AutoCloseable
{
    private final Path signingStore;
    private final ReadOnceSecret signingPassword;
    private final ReadOnceSecret mfaCode;

    public DecisionCredentials(Path signingStore, ReadOnceSecret signingPassword, ReadOnceSecret mfaCode)
    {
        this.signingStore = signingStore;
        this.signingPassword = signingPassword;
        this.mfaCode = mfaCode;
    }

    public Path getSigningStore()
    {
        return signingStore;
    }

    public char[] readPassword()
    {
        char[] password = signingPassword.readOnce();
        return password;
    }

    public char[] readCode()
    {
        char[] code = mfaCode.readOnce();
        return code;
    }

    @Override
    public void close()
    {
        signingPassword.close();
        mfaCode.close();
    }
}
