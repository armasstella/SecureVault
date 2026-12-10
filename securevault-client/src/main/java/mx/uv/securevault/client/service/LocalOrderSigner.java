package mx.uv.securevault.client.service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.logging.Logger;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.signature.RsaDigitalSignature;
import mx.uv.securevault.security.tls.KeyStoreLoader;

public final class LocalOrderSigner
{
    private static final int MAX_STORE_BYTES = 64 * 1024;
    private static final Logger LOGGER = Logger.getLogger(LocalOrderSigner.class.getName());
    private final String alias;
    private final RsaDigitalSignature signatures = new RsaDigitalSignature();
    private final KeyStoreLoader keyStoreLoader = new KeyStoreLoader();

    public LocalOrderSigner(String alias)
    {
        this.alias = alias;
    }

    public byte[] sign(byte[] canonical, Path path, char[] password)
    {
        byte[] signature = null;
        try
        {
            if (password.length > 0 && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                && Files.size(path) <= MAX_STORE_BYTES)
            {
                KeyStore store = keyStoreLoader.load(path, password);
                PrivateKey privateKey = keyStoreLoader.loadPrivateKey(store, alias, password);
                signature = signatures.sign(canonical, privateKey).orElse(null);
            }
        }
        catch (CryptographyException exception)
        {
            signature = null;
        }
        catch (IOException exception)
        {
            LOGGER.warning("No fue posible acceder al almacén de firma.");
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió acceder al almacén de firma.");
        }
        finally
        {
            Arrays.fill(password, '\0');
        }
        return signature;
    }
}
