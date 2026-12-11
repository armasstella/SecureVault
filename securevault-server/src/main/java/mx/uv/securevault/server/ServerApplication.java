package mx.uv.securevault.server;

import java.io.Console;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import mx.uv.securevault.contracts.communication.ConnectionRateLimiter;
import mx.uv.securevault.contracts.communication.NetworkConfiguration;
import mx.uv.securevault.contracts.communication.TlsConnectionListener;
import mx.uv.securevault.dataaccess.connection.DatabaseConfiguration;
import mx.uv.securevault.dataaccess.connection.DatabaseHealthCheck;
import mx.uv.securevault.dataaccess.connection.MySqlConnectionFactory;
import mx.uv.securevault.security.authentication.PskConfiguration;
import mx.uv.securevault.security.authentication.MfaSecretCipher;
import mx.uv.securevault.security.authentication.PasswordHasher;
import mx.uv.securevault.dataaccess.repository.MfaRepository;
import mx.uv.securevault.dataaccess.repository.UserRepository;
import mx.uv.securevault.dataaccess.repository.RevokedTokenRepository;
import mx.uv.securevault.server.service.JwtTokenService;
import mx.uv.securevault.server.service.MfaVerificationService;
import mx.uv.securevault.server.service.PasswordVerificationService;
import mx.uv.securevault.server.service.RequestDispatcher;
import mx.uv.securevault.server.service.OrderRegistrationService;
import mx.uv.securevault.server.service.OrderAuthorizationService;
import mx.uv.securevault.server.service.OrderIntegrityVerifier;
import mx.uv.securevault.dataaccess.repository.OrderRepository;
import mx.uv.securevault.dataaccess.repository.AuditChainRepository;
import mx.uv.securevault.dataaccess.repository.AuditReadRepository;
import mx.uv.securevault.server.service.AuditService;
import mx.uv.securevault.security.encryption.OrderCipher;
import mx.uv.securevault.server.service.SessionService;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.configuration.WindowsCredentialStore;
import mx.uv.securevault.security.configuration.WindowsCredentialStore.Profile;
import mx.uv.securevault.security.logging.LogConfiguration;
import mx.uv.securevault.security.exceptions.CryptographyException;
import mx.uv.securevault.security.tls.KeyStoreLoader;
import mx.uv.securevault.security.tls.TlsContextFactory;
import mx.uv.securevault.server.communication.ServerRequestHandler;

public final class ServerApplication
{
    private static final int ARGUMENT_COUNT = 5;
    private static final int CONNECTIONS_PER_SECOND = 32;
    private static final int DEFAULT_WORKERS = 8;
    private static final int MAX_WORKERS = 16;
    private static final int MAX_RATE = 1000;
    private static final int TLS_IDENTITY_PASSWORD = 0;
    private static final int DATABASE_PASSWORD = 1;
    private static final int DATABASE_TRUST_PASSWORD = 2;
    private static final int APPLICATION_KEYS_PASSWORD = 3;
    private static final String WORKERS_PROPERTY = "securevault.maxConnections";
    private static final String RATE_PROPERTY = "securevault.connectionsPerSecond";
    private static final Logger LOGGER = Logger.getLogger(ServerApplication.class.getName());

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();
        if (args.length == ARGUMENT_COUNT)
        {
            if (LogConfiguration.start("server", console))
            {
                ServerApplication application = new ServerApplication();
                success = application.start(args);
            }
        }
        else
        {
            LOGGER.severe("Configura los argumentos de inicio con identidad TLS, dirección de escucha, puerto, almacén de confianza MySQL y almacén MFA/JWT/órdenes.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private boolean start(String[] args)
    {
        boolean success = false;
        NetworkConfiguration configuration = new NetworkConfiguration();
        Optional<InetSocketAddress> address = configuration.parseAddress(args[1], args[2]);
        Optional<Integer> workers = configuration.readLimit(WORKERS_PROPERTY, DEFAULT_WORKERS, MAX_WORKERS);
        Optional<Integer> rate = configuration.readLimit(RATE_PROPERTY, CONNECTIONS_PER_SECOND, MAX_RATE);
        if (address.isPresent() && workers.isPresent() && rate.isPresent())
        {
            Optional<byte[]> configuredPsk = new PskConfiguration().load();
            if (configuredPsk.isPresent())
            {
                byte[] psk = configuredPsk.get();
                try
                {
                    Optional<WindowsCredentialStore> protectedProfile = WindowsCredentialStore.open(Profile.SERVER);
                    if (protectedProfile.isPresent())
                    {
                        try (WindowsCredentialStore credentials = protectedProfile.get();
                             MySqlConnectionFactory database = new DatabaseConfiguration().prepare(Paths.get(args[3]),
                                 credentials.password(DATABASE_PASSWORD), credentials.password(DATABASE_TRUST_PASSWORD)))
                        {
                            if (database != null)
                            {
                                ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader();
                                SSLContext identity = reader.readServerContext(Paths.get(args[0]),
                                    credentials.password(TLS_IDENTITY_PASSWORD));
                                char[] keyStorePassword = credentials.password(APPLICATION_KEYS_PASSWORD);
                                KeyStore applicationKeys = new KeyStoreLoader().load(Paths.get(args[4]), keyStorePassword);
                                try (MfaSecretCipher secretCipher = MfaSecretCipher.read(applicationKeys, keyStorePassword);
                                     JwtTokenService tokens = JwtTokenService.read(applicationKeys, keyStorePassword);
                                     OrderCipher orderCipher = OrderCipher.read(applicationKeys, keyStorePassword))
                                {
                                    credentials.close();
                                    if (new DatabaseHealthCheck(database).verify())
                                    {
                                        AuditChainRepository audit = new AuditChainRepository(database);
                                        OrderRepository repository = new OrderRepository(database, audit);
                                        OrderIntegrityVerifier integrity = new OrderIntegrityVerifier(repository, orderCipher);
                                        OrderRegistrationService orders = new OrderRegistrationService(repository, orderCipher, integrity);
                                        PasswordVerificationService passwords = new PasswordVerificationService(new UserRepository(database), new PasswordHasher());
                                        MfaVerificationService mfa = new MfaVerificationService(new MfaRepository(database), secretCipher);
                                        SessionService sessions = new SessionService(tokens, new RevokedTokenRepository(database));
                                        OrderAuthorizationService authorizations = new OrderAuthorizationService(repository, integrity, mfa);
                                        AuditService auditor = new AuditService(new AuditReadRepository(database), audit, repository, integrity);
                                        RequestDispatcher dispatcher = new RequestDispatcher(passwords, mfa, sessions, orders, authorizations, audit, auditor);
                                        ServerRequestHandler handler = new ServerRequestHandler(psk, dispatcher);
                                        ConnectionRateLimiter limiter = new ConnectionRateLimiter(rate.get());
                                        TlsConnectionListener service = new TlsConnectionListener(handler, limiter, workers.get());
                                        success = listen(identity, address.get(), service);
                                    }
                                }
                            }
                        }
                    }
                }
                catch (CryptographyException exception)
                {
                    LOGGER.severe("No fue posible preparar los almacenes criptográficos del servidor.");
                }
                catch (InvalidPathException exception)
                {
                    LOGGER.severe("Una ruta de almacén criptográfico no es válida.");
                }
                finally
                {
                    Arrays.fill(psk, (byte) 0);
                }
            }
        }

        return success;
    }

    private boolean listen(SSLContext identity, InetSocketAddress address, TlsConnectionListener service)
    {
        boolean success = false;
        try (SSLServerSocket listener = (SSLServerSocket) identity.getServerSocketFactory().createServerSocket())
        {
            TlsContextFactory factory = new TlsContextFactory();
            factory.configureServerSocket(listener);
            success = service.serve(listener, address);
        }
        catch (IOException exception)
        {
            success = false;
            LOGGER.severe("No fue posible abrir o cerrar el socket de escucha TLS.");
        }

        return success;
    }
}
