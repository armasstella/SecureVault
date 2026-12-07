package mx.uv.securevault.contracts.communication;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public final class ConnectionControlsSmokeTest
{
    private static final long START = 1L;
    private static final long SECOND = TimeUnit.SECONDS.toNanos(1);

    public static void main(String[] args)
    {
        boolean success = false;
        try
        {
            success = checkRateLimit() && checkCapacity() && checkConfiguration()
                && checkLimits() && checkConnectionScope();
        }
        catch (IOException exception)
        {
            System.err.println("No fue posible preparar los sockets de prueba.");
        }
        if (success)
        {
            System.out.println("PASS: límites por IP, expiración, configuración y cierre de sockets.");
        }
        else
        {
            System.err.println("FAIL: controles de conexión.");
            System.exit(1);
        }
    }

    private static boolean checkRateLimit() throws UnknownHostException
    {
        ConnectionRateLimiter limiter = new ConnectionRateLimiter(2);
        InetAddress first = InetAddress.getByAddress(new byte[] {127, 0, 0, 1});
        InetAddress second = InetAddress.getByAddress(new byte[] {127, 0, 0, 2});
        boolean valid = limiter.allowAt(first, START) && limiter.allowAt(first, START)
            && !limiter.allowAt(first, START) && limiter.allowAt(second, START)
            && !limiter.allowAt(first, START + SECOND - 1)
            && limiter.allowAt(first, START + SECOND);

        return valid;
    }

    private static boolean checkCapacity() throws UnknownHostException
    {
        ConnectionRateLimiter limiter = new ConnectionRateLimiter(1);
        boolean valid = true;
        int index = 0;
        while (index < 4096 && valid)
        {
            byte[] bytes = {10, 0, (byte) (index / 256), (byte) (index % 256)};
            InetAddress address = InetAddress.getByAddress(bytes);
            valid = limiter.allowAt(address, START);
            index++;
        }
        InetAddress extra = InetAddress.getByAddress(new byte[] {10, 1, 0, 0});
        valid = valid && !limiter.allowAt(extra, START) && limiter.allowAt(extra, START + SECOND);

        return valid;
    }

    private static boolean checkConfiguration()
    {
        NetworkConfiguration configuration = new NetworkConfiguration();
        boolean valid = configuration.parseAddress("localhost", "5505").isPresent()
            && !configuration.parseAddress("localhost", "0").isPresent()
            && !configuration.parseAddress("localhost", "65536").isPresent()
            && !configuration.parseAddress("localhost", "invalid").isPresent()
            && !configuration.parseAddress("", "5505").isPresent();

        return valid;
    }

    private static boolean checkLimits()
    {
        String property = "securevault.smoke.limit";
        NetworkConfiguration configuration = new NetworkConfiguration();
        boolean valid = false;
        try
        {
            System.clearProperty(property);
            valid = configuration.readLimit(property, 8, 16).get() == 8;
            System.setProperty(property, "16");
            valid = valid && configuration.readLimit(property, 8, 16).get() == 16;
            System.setProperty(property, "17");
            valid = valid && !configuration.readLimit(property, 8, 16).isPresent();
            System.setProperty(property, "invalid");
            valid = valid && !configuration.readLimit(property, 8, 16).isPresent();
        }
        catch (SecurityException exception)
        {
            valid = false;
            System.err.println("No fue posible modificar las propiedades de prueba.");
        }
        finally
        {
            System.clearProperty(property);
        }

        return valid;
    }

    private static boolean checkConnectionScope()
    {
        boolean valid = false;
        try (SSLSocket client = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
             Socket backend = new Socket(); Socket extra = new Socket();
             SSLSocket backendTls = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
             ConnectionScope connection = new ConnectionScope(client))
        {
            valid = connection.attachBackend(backend) && !connection.attachBackend(extra)
                && connection.attachBackendTls(backendTls);
            connection.close();
            valid = valid && client.isClosed() && backend.isClosed() && backendTls.isClosed()
                && !connection.attachBackend(extra) && !connection.attachBackendTls(backendTls);
        }
        catch (IOException exception)
        {
            valid = false;
            System.err.println("No fue posible preparar o cerrar los sockets de prueba.");
        }

        return valid;
    }
}
