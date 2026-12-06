package mx.uv.securevault.contracts.communication;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.SocketException;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public final class TlsConnectionListener
{
    private static final int MAX_CONNECTIONS = 4;
    private static final int BACKLOG = 16;
    private static final int CONNECTION_DEADLINE_SECONDS = 20;
    private static final long NOTICE_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(10);
    private static final Logger LOGGER = Logger.getLogger(TlsConnectionListener.class.getName());

    private final ThreadPoolExecutor workers = new ThreadPoolExecutor(MAX_CONNECTIONS, MAX_CONNECTIONS,
        0L, TimeUnit.SECONDS, new SynchronousQueue<Runnable>());
    private final ScheduledThreadPoolExecutor deadlines = new ScheduledThreadPoolExecutor(1);
    private final Set<SSLSocket> activeSockets = Collections.newSetFromMap(new ConcurrentHashMap<SSLSocket, Boolean>());
    private final ConnectionHandler handler;
    private final ConnectionRateLimiter limiter;
    private long lastNotice;
    private boolean noticeRecorded;

    public TlsConnectionListener(ConnectionHandler handler, ConnectionRateLimiter limiter)
    {
        this.handler = handler;
        this.limiter = limiter;
        deadlines.setRemoveOnCancelPolicy(true);
    }

    public boolean serve(SSLServerSocket listener, InetSocketAddress address)
    {
        boolean success = false;
        try
        {
            listener.bind(address, BACKLOG);
            LOGGER.info("Servicio TCP/TLS listo en el puerto " + listener.getLocalPort() + ".");
            while (!listener.isClosed())
            {
                SSLSocket socket = (SSLSocket) listener.accept();
                dispatch(socket);
            }
            success = true;
        }
        catch (SocketException exception)
        {
            success = listener.isClosed();
            if (!success)
            {
                LOGGER.severe("El socket de escucha dejó de aceptar conexiones.");
            }
        }
        catch (IOException exception)
        {
            LOGGER.severe("Falló la escucha TCP/TLS. Tipo: " + exception.getClass().getSimpleName());
        }
        finally
        {
            stopWorkers();
        }

        return success;
    }

    private void dispatch(SSLSocket socket)
    {
        if (limiter.allow(socket.getInetAddress()))
        {
            activeSockets.add(socket);
            try
            {
                workers.execute(() -> handle(socket));
            }
            catch (RejectedExecutionException exception)
            {
                activeSockets.remove(socket);
                closeSocket(socket);
                reportRejection("Conexión rechazada: capacidad simultánea agotada.");
            }
        }
        else
        {
            closeSocket(socket);
            reportRejection("Conexión rechazada: límite por dirección IP o capacidad del registro agotada.");
        }
    }

    private void handle(SSLSocket socket)
    {
        ScheduledFuture<?> deadline = null;
        try (SSLSocket connection = socket)
        {
            deadline = deadlines.schedule(() -> expire(connection), CONNECTION_DEADLINE_SECONDS, TimeUnit.SECONDS);
            ConnectionState state = handler.handle(connection);
            if (state == ConnectionState.COMPLETED)
            {
                LOGGER.info("Intercambio de comunicación completado.");
            }
        }
        catch (RejectedExecutionException exception)
        {
            LOGGER.warning("No fue posible programar el plazo de la conexión.");
        }
        catch (IOException exception)
        {
            LOGGER.warning("No fue posible cerrar normalmente la conexión TLS.");
        }
        finally
        {
            if (deadline != null)
            {
                deadline.cancel(false);
            }
            activeSockets.remove(socket);
        }
    }

    private void expire(SSLSocket socket)
    {
        LOGGER.warning("Conexión cerrada por exceder el plazo máximo de atención.");
        closeSocket(socket);
    }

    private void closeSocket(SSLSocket socket)
    {
        try
        {
            socket.close();
        }
        catch (IOException exception)
        {
            LOGGER.warning("No fue posible cerrar el socket rechazado o vencido.");
        }
    }

    private void reportRejection(String message)
    {
        long now = System.nanoTime();
        if (!noticeRecorded || now - lastNotice >= NOTICE_INTERVAL_NANOS)
        {
            LOGGER.warning(message);
            lastNotice = now;
            noticeRecorded = true;
        }
    }

    private void stopWorkers()
    {
        workers.shutdownNow();
        for (SSLSocket socket : activeSockets)
        {
            closeSocket(socket);
        }
        boolean interrupted = false;
        while (!workers.isTerminated())
        {
            try
            {
                workers.awaitTermination(1, TimeUnit.SECONDS);
            }
            catch (InterruptedException exception)
            {
                interrupted = true;
                LOGGER.warning("Se interrumpió la espera de cierre de los trabajadores.");
            }
        }
        deadlines.shutdownNow();
        if (interrupted)
        {
            Thread.currentThread().interrupt();
        }
    }
}
