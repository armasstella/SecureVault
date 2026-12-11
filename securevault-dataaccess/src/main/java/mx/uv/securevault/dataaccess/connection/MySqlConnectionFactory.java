package mx.uv.securevault.dataaccess.connection;

import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Properties;

public final class MySqlConnectionFactory implements AutoCloseable
{
    private static final String DATABASE_URL = "jdbc:mysql://localhost:3306/securevault";
    private static final String DATABASE_USER = "securevault_app";
    private static final String TIMEOUT_MS = "5000";
    private static final String SESSION_VARIABLES =
        "sql_mode='STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION';innodb_lock_wait_timeout=5";

    private final Path trustStore;
    private final char[] databasePassword;
    private final char[] trustStorePassword;

    MySqlConnectionFactory(Path trustStore, char[] databasePassword, char[] trustStorePassword)
    {
        this.trustStore = trustStore;
        this.databasePassword = databasePassword;
        this.trustStorePassword = trustStorePassword;
    }

    public Connection open() throws SQLException
    {
        Properties properties = new Properties();
        Connection connection;
        try
        {
            configureProperties(properties);
            connection = DriverManager.getConnection(DATABASE_URL, properties);
        }
        finally
        {
            properties.clear();
        }

        return connection;
    }

    @Override
    public synchronized void close()
    {
        Arrays.fill(databasePassword, '\0');
        Arrays.fill(trustStorePassword, '\0');
    }

    private synchronized void configureProperties(Properties properties)
    {
        properties.setProperty("user", DATABASE_USER);
        properties.setProperty("password", new String(databasePassword));
        properties.setProperty("sslMode", "VERIFY_CA");
        properties.setProperty("tlsVersions", "TLSv1.2,TLSv1.3");
        properties.setProperty("trustCertificateKeyStoreUrl", trustStore.toUri().toString());
        properties.setProperty("trustCertificateKeyStoreType", "PKCS12");
        properties.setProperty("trustCertificateKeyStorePassword", new String(trustStorePassword));
        properties.setProperty("fallbackToSystemTrustStore", "false");
        properties.setProperty("fallbackToSystemKeyStore", "false");
        properties.setProperty("connectTimeout", TIMEOUT_MS);
        properties.setProperty("socketTimeout", TIMEOUT_MS);
        properties.setProperty("autoReconnect", "false");
        properties.setProperty("allowPublicKeyRetrieval", "false");
        properties.setProperty("allowMultiQueries", "false");
        properties.setProperty("allowLoadLocalInfile", "false");
        properties.setProperty("allowUrlInLocalInfile", "false");
        properties.setProperty("useServerPrepStmts", "true");
        properties.setProperty("sessionVariables", SESSION_VARIABLES);
    }
}
