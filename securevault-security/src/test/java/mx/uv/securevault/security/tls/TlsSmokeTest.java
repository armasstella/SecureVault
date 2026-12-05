package mx.uv.securevault.security.tls;

import java.io.Console;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class TlsSmokeTest
{
    private static final int TIMEOUT_MS = 5000;
    private static final int TEST_BYTE = 42;
    private static final int STORE_COUNT = 3;

    public static void main(String[] args) throws CryptographyException, IOException,
        InterruptedException, ExecutionException, TimeoutException
    {
        Console console = System.console();
        if (args.length == STORE_COUNT && console != null)
        {
            char[] identityPassword = console.readPassword("Contraseña del almacén de identidad: ");
            char[] trustedPassword = console.readPassword("Contraseña del almacén de confianza: ");
            char[] unrelatedPassword = console.readPassword("Contraseña del almacén ajeno: ");
            try
            {
                KeyStoreLoader loader = new KeyStoreLoader();
                KeyStore identity = loader.load(Paths.get(args[0]), identityPassword);
                KeyStore trusted = loader.load(Paths.get(args[1]), trustedPassword);
                KeyStore unrelated = loader.load(Paths.get(args[2]), unrelatedPassword);
                TlsContextFactory factory = new TlsContextFactory();
                runChecks(factory.createServerContext(identity, identityPassword),
                    factory.createClientContext(trusted), factory.createClientContext(unrelated));
            }
            catch (CryptographyException exception)
            {
                System.err.println("No fue posible preparar los almacenes de prueba.");
                throw exception;
            }
            finally
            {
                clear(identityPassword);
                clear(trustedPassword);
                clear(unrelatedPassword);
            }
        }
        else
        {
            System.err.println("Ejecuta la prueba en una terminal con las tres rutas de almacenes.");
            System.exit(1);
        }
    }

    static void runChecks(SSLContext serverContext, SSLContext trustedContext, SSLContext unrelatedContext)
        throws IOException, InterruptedException, ExecutionException, TimeoutException
    {
        boolean trusted = checkConnection(serverContext, trustedContext, "localhost");
        boolean wrongName = checkConnection(serverContext, trustedContext, "127.0.0.1");
        boolean unrelated = checkConnection(serverContext, unrelatedContext, "localhost");
        if (!trusted || wrongName || unrelated)
        {
            throw new AssertionError("Falló una comprobación de confianza TLS.");
        }
        System.out.println("PASS: certificado confiable, nombre incorrecto y certificado no confiable.");
    }

    private static boolean checkConnection(SSLContext serverContext, SSLContext clientContext, String host)
        throws IOException, InterruptedException, ExecutionException, TimeoutException
    {
        TlsContextFactory factory = new TlsContextFactory();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        boolean clientAccepted;
        try (SSLServerSocket listener = (SSLServerSocket) serverContext.getServerSocketFactory()
            .createServerSocket(0, 1, InetAddress.getByName("127.0.0.1")))
        {
            factory.configureServerSocket(listener);
            listener.setSoTimeout(TIMEOUT_MS);
            Future<Boolean> serverAccepted = executor.submit(new ServerCheck(listener));
            clientAccepted = connect(clientContext, host, listener.getLocalPort());
            if (serverAccepted.get(TIMEOUT_MS, TimeUnit.MILLISECONDS) != clientAccepted)
            {
                throw new AssertionError("Cliente y servidor no coinciden sobre el resultado TLS.");
            }
        }
        catch (IOException exception)
        {
            System.err.println("Falló la comunicación de la prueba local TLS.");
            throw exception;
        }
        finally
        {
            executor.shutdownNow();
        }
        return clientAccepted;
    }

    private static boolean connect(SSLContext context, String host, int port) throws IOException
    {
        boolean accepted = false;
        try (Socket transport = new Socket())
        {
            transport.connect(new InetSocketAddress("127.0.0.1", port), TIMEOUT_MS);
            try (SSLSocket socket = (SSLSocket) context.getSocketFactory()
                .createSocket(transport, host, port, true))
            {
                new TlsContextFactory().configureClientSocket(socket);
                socket.setSoTimeout(TIMEOUT_MS);
                socket.startHandshake();
                accepted = socket.getInputStream().read() == TEST_BYTE
                    && "TLSv1.2".equals(socket.getSession().getProtocol());
            }
            catch (SSLHandshakeException exception)
            {
                System.out.println("Rechazo TLS durante la prueba: " + host);
            }
        }
        catch (IOException exception)
        {
            System.err.println("Falló el intercambio TLS local.");
            throw exception;
        }
        return accepted;
    }

    private static void clear(char[] password)
    {
        if (password != null)
        {
            Arrays.fill(password, '\0');
        }
    }

    private static final class ServerCheck implements Callable<Boolean>
    {
        private final SSLServerSocket listener;

        private ServerCheck(SSLServerSocket listener)
        {
            this.listener = listener;
        }

        @Override
        public Boolean call() throws IOException
        {
            boolean accepted = false;
            try (SSLSocket socket = (SSLSocket) listener.accept())
            {
                socket.setSoTimeout(TIMEOUT_MS);
                socket.startHandshake();
                socket.getOutputStream().write(TEST_BYTE);
                socket.getOutputStream().flush();
                accepted = true;
            }
            catch (SSLHandshakeException exception)
            {
                System.out.println("El servidor rechazó el handshake de prueba.");
            }
            catch (SSLException exception)
            {
                System.out.println("El servidor recibió una alerta TLS de prueba.");
            }
            catch (SocketException exception)
            {
                System.out.println("El cliente cerró el socket de prueba.");
            }
            return accepted;
        }
    }
}
