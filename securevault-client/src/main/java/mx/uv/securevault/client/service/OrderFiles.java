package mx.uv.securevault.client.service;

import java.nio.file.Path;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;

public final class OrderFiles implements AutoCloseable
{
    private final Path document;
    private final Path signingStore;
    private final ReadOnceSecret password;

    public OrderFiles(Path document, Path signingStore, ReadOnceSecret password)
    {
        this.document = document;
        this.signingStore = signingStore;
        this.password = password;
    }

    public Path getDocument()
    {
        return document;
    }

    public Path getSigningStore()
    {
        return signingStore;
    }

    public char[] readPassword()
    {
        char[] secret = password.readOnce();
        return secret;
    }

    @Override
    public void close()
    {
        password.close();
    }
}
