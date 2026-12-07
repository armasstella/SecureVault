package mx.uv.securevault.contracts.communication;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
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
    private static final int BACKLOG = 16;
    private static final int CONNECTION_DEADLINE_SECONDS = 20;
    private static final int SHUTDOWN_TIMEOUT_SECONDS = 5;
    private static final long NOTICE_INTERVAL_NANOS = TimeUnit.SECONDS.toNanos(10);
    private static final Logger LOGGER = Logger.getLogger(TlsConnectionListener.class.getName());

    private final ThreadPoolExecutor workers;
    private final ScheduledThreadPoolExecutor deadlines;
    private final Set<ConnectionScope> activeConnections = Collections.newSetFromMap(
        new ConcurrentHashMap<ConnectionScope, Boolean>());
    private final IConnectionHandler handler;
    private final ConnectionRateLimiter limiter;
    private long lastNotice;
    private boolean noticeRecorded;

    public TlsConnectionListener(IConnectionHandler handler, ConnectionRateLimiter limiter, int maxConnections)
    {
        this.handler = handler;
        this.limiter = limiter;
        workers = new ThreadPoolExecutor(maxConnections, maxConnections, 0L, TimeUnit.SECONDS,
            new SynchronousQueue<Runnable>());
        deadlines = new ScheduledThreadPoolExecutor(maxConnections);
        deadlines.setRemoveOnCancelPolicy(true);
    }

    public boolean serve(SSLServerSocket listener, InetSocketAddress address)
    {
        boolean success = false;
        CountDownLatch stopped = new CountDownLatch(1);
        Thread shutdownHook = new Thread(() -> requestShutdown(listener, stopped));
        boolean hookRegistered = false;
        try
        {
            listener.bind(address, BACKLOG);
            Runtime.getRuntime().addShutdownHook(shutdownHook);
            hookRegistered = true;
            LOGGER.info("Servicio TCP/TLS listo en el puerto " + listener.getLocalPort() + ".");
            while (!listener.isClosed())
            {
                SSLSocket socket = (SSLSocket) listener.accept();
                dispatch(socket);
            }
            success = true;
        }
        catch (IOException exception)
        {
            success = listener.isClosed();
            if (!success)
            {
                LOGGER.severe("Falló la escucha TCP/TLS. Tipo: " + exception.getClass().getSimpleName());
            }
        }
        finally
        {
            success = stopWorkers() && success;
            stopped.countDown();
            if (hookRegistered)
            {
                removeShutdownHook(shutdownHook);
            }
        }

        return success;
    }

    private void dispatch(SSLSocket socket)
    {
        ConnectionScope connection = new ConnectionScope(socket);
        if (limiter.allow(socket.getInetAddress()))
        {
            activeConnections.add(connection);
            try
            {
                workers.execute(() -> handle(connection));
            }
            catch (RejectedExecutionException exception)
            {
                activeConnections.remove(connection);
                connection.close();
                reportRejection("Conexión rechazada: capacidad simultánea agotada.");
            }
        }
        else
        {
            connection.close();
            reportRejection("Conexión rechazada: límite por dirección IP o capacidad del registro agotada.");
        }
    }

    private void handle(ConnectionScope connection)
    {
        ScheduledFuture<?> deadline = null;
        try (ConnectionScope exchange = connection)
        {
            deadline = deadlines.schedule(() -> expire(exchange), CONNECTION_DEADLINE_SECONDS, TimeUnit.SECONDS);
            ConnectionState state = handler.handle(exchange);
            if (state == ConnectionState.COMPLETED)
            {
                LOGGER.info("Intercambio de comunicación completado.");
            }
        }
        catch (RejectedExecutionException exception)
        {
            LOGGER.warning("No fue posible programar el plazo de la conexión.");
        }
        finally
        {
            if (deadline != null)
            {
                deadline.cancel(false);
            }
            activeConnections.remove(connection);
        }
    }

    private void expire(ConnectionScope connection)
    {
        LOGGER.warning("Conexión cerrada por exceder el plazo máximo de atención.");
        connection.close();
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

    private boolean stopWorkers()
    {
        boolean stopped = false;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(SHUTDOWN_TIMEOUT_SECONDS);
        workers.shutdownNow();
        for (ConnectionScope connection : activeConnections)
        {
            deadlines.execute(connection::close);
        }
        try
        {
            boolean workersStopped = awaitTermination(workers, deadline);
            deadlines.shutdownNow();
            boolean deadlinesStopped = awaitTermination(deadlines, deadline);
            stopped = workersStopped && deadlinesStopped;
            if (!stopped)
            {
                LOGGER.severe("Los ejecutores no terminaron dentro del plazo de cierre.");
            }
        }
        catch (InterruptedException exception)
        {
            Thread.currentThread().interrupt();
            LOGGER.warning("Se interrumpió la espera de cierre de los trabajadores.");
        }
        finally
        {
            deadlines.shutdownNow();
        }

        return stopped;
    }

    private boolean awaitTermination(ExecutorService executor, long deadline) throws InterruptedException
    {
        long remaining = Math.max(0L, deadline - System.nanoTime());
        boolean terminated = executor.awaitTermination(remaining, TimeUnit.NANOSECONDS);

        return terminated;
    }

    private void requestShutdown(SSLServerSocket listener, CountDownLatch stopped)
    {
        try
        {
            listener.close();
            boolean finished = stopped.await(SHUTDOWN_TIMEOUT_SECONDS + 1, TimeUnit.SECONDS);
            if (!finished)
            {
                LOGGER.warning("El servicio no confirmó su cierre dentro del plazo previsto.");
            }
        }
        catch (IOException exception)
        {
            LOGGER.warning("No fue posible cerrar el socket de escucha.");
        }
        catch (InterruptedException exception)
        {
            Thread.currentThread().interrupt();
        }
    }

    private void removeShutdownHook(Thread shutdownHook)
    {
        try
        {
            Runtime.getRuntime().removeShutdownHook(shutdownHook);
        }
        catch (IllegalStateException exception)
        {
            LOGGER.fine("La máquina virtual ya está cerrándose.");
        }
    }
}
