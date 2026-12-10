package mx.uv.securevault.client.service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.util.Arrays;
import java.util.logging.Logger;
import mx.uv.securevault.client.communication.SecureClient;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderDetails;
import mx.uv.securevault.domain.order.OrderSignatureEncoder;
import mx.uv.securevault.domain.order.OrderSubmissionCodec;
import mx.uv.securevault.domain.primitives.OrderId;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.integrity.Sha256Hasher;
import mx.uv.securevault.security.signature.RsaDigitalSignature;
import mx.uv.securevault.security.tls.KeyStoreLoader;

public final class OrderRegistrationService
{
    private static final String SIGNING_ALIAS = "operator-signing";
    private static final int MAX_STORE_BYTES = 64 * 1024;
    private static final Logger LOGGER = Logger.getLogger(OrderRegistrationService.class.getName());
    private final SecureClient client;
    private final OrderSignatureEncoder encoder = new OrderSignatureEncoder();
    private final OrderSubmissionCodec codec = new OrderSubmissionCodec();
    private final Sha256Hasher hasher = new Sha256Hasher();
    private final RsaDigitalSignature signatures = new RsaDigitalSignature();
    private final KeyStoreLoader keyStoreLoader = new KeyStoreLoader();

    public OrderRegistrationService(SecureClient client)
    {
        this.client = client;
    }

    public ResultCode register(String token, OrderDetails details, OrderFiles files)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.SESSION_IDENTITY, token, new byte[0]);
        if (reply != null)
        {
            status = reply.getCode();
            if (status == ResultCode.SUCCESS)
            {
                Order.Origin origin = readOrigin(reply);
                status = ResultCode.INTERNAL_ERROR;
                if (origin != null)
                {
                    try
                    {
                        byte[] payload = preparePayload(origin, details, files);
                        status = ResultCode.INVALID_REQUEST;
                        if (payload != null)
                        {
                            status = sendOrder(token, payload);
                        }
                    }
                    catch (CryptographyException exception)
                    {
                        status = ResultCode.INTERNAL_ERROR;
                    }
                }
            }
            reply.clearPayload();
        }
        return status;
    }

    private Order.Origin readOrigin(ProtocolMessage<ResultCode> reply)
    {
        Order.Origin origin = null;
        if (reply.getPayload().length == Long.BYTES)
        {
            long operatorId = ByteBuffer.wrap(reply.getPayload()).getLong();
            origin = Order.Origin.create(OrderId.generate(), operatorId, System.currentTimeMillis());
        }
        return origin;
    }

    private byte[] preparePayload(Order.Origin origin, OrderDetails details, OrderFiles files)
        throws CryptographyException
    {
        byte[] payload = null;
        byte[] document = readDocument(files.getDocument());
        byte[] canonical = null;
        byte[] signature = null;
        try
        {
            if (codec.isPdf(document))
            {
                byte[] hash = hasher.hash(document).orElse(null);
                Order order = Order.create(origin, details, hash);
                if (order != null)
                {
                    canonical = encoder.encode(order);
                    signature = sign(canonical, files);
                    payload = codec.encode(order, document, signature);
                }
            }
        }
        catch (ProviderException exception)
        {
            LOGGER.warning("No fue posible preparar la firma de la orden.");
            throw new CryptographyException("No fue posible preparar la orden.", exception);
        }
        finally
        {
            clear(document);
            clear(canonical);
            clear(signature);
        }
        return payload;
    }

    private byte[] readDocument(Path path)
    {
        byte[] document = null;
        byte[] buffer = new byte[OrderSubmissionCodec.MAX_DOCUMENT_BYTES + 1];
        if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
        {
            try (InputStream input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS))
            {
                int total = 0;
                int count = 0;
                while (total < buffer.length && count != -1)
                {
                    count = input.read(buffer, total, buffer.length - total);
                    if (count > 0)
                    {
                        total += count;
                    }
                }
                if (total > 0 && total <= OrderSubmissionCodec.MAX_DOCUMENT_BYTES)
                {
                    document = Arrays.copyOf(buffer, total);
                }
            }
            catch (IOException exception)
            {
                clear(document);
                document = null;
                LOGGER.warning("No fue posible leer el documento de respaldo.");
            }
            catch (SecurityException exception)
            {
                clear(document);
                document = null;
                LOGGER.warning("No se permitió leer el documento de respaldo.");
            }
            finally
            {
                clear(buffer);
            }
        }
        return document;
    }

    private byte[] sign(byte[] canonical, OrderFiles files)
    {
        byte[] signature = null;
        char[] password = files.readPassword();
        try
        {
            Path path = files.getSigningStore();
            if (password.length > 0 && Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                && Files.size(path) <= MAX_STORE_BYTES)
            {
                KeyStore store = keyStoreLoader.load(path, password);
                PrivateKey privateKey = keyStoreLoader.loadPrivateKey(store, SIGNING_ALIAS, password);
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

    private ResultCode sendOrder(String token, byte[] payload)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.REGISTER_ORDER, token, payload);
        if (reply != null)
        {
            status = reply.getCode();
            if (reply.getPayload().length != 0)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
            reply.clearPayload();
        }
        return status;
    }

    private void clear(byte[] data)
    {
        if (data != null)
        {
            Arrays.fill(data, (byte) 0);
        }
    }
}
