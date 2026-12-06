package mx.uv.securevault.contracts.communication;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.TimeUnit;

public final class ConnectionControlsSmokeTest
{
    private static final long START = 1L;
    private static final long MINUTE = TimeUnit.MINUTES.toNanos(1);

    public static void main(String[] args)
    {
        boolean success = false;
        try
        {
            success = checkRateLimit() && checkCapacity() && checkConfiguration();
        }
        catch (UnknownHostException exception)
        {
            System.err.println("No fue posible preparar las direcciones de prueba.");
        }
        if (success)
        {
            System.out.println("PASS: límites por IP, expiración, capacidad del registro y configuración.");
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
            && !limiter.allowAt(first, START + MINUTE - 1)
            && limiter.allowAt(first, START + MINUTE);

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
        valid = valid && !limiter.allowAt(extra, START) && limiter.allowAt(extra, START + MINUTE);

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
}
