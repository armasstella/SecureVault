package mx.uv.securevault.client;

import java.net.InetSocketAddress;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.List;
import java.util.Optional;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.control.Alert;
import javafx.stage.Stage;
import mx.uv.securevault.client.communication.SecureClient;
import mx.uv.securevault.client.presentation.ViewNavigator;
import mx.uv.securevault.client.service.AuthenticationService;
import mx.uv.securevault.contracts.communication.NetworkConfiguration;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.configuration.WindowsCredentialStore;
import mx.uv.securevault.security.configuration.WindowsCredentialStore.Profile;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class ClientApplication extends Application
{
    private static final int ARGUMENT_COUNT = 4;
    private static final int TLS_TRUST_PASSWORD = 0;
    private static final int HYBRID_TRUST_PASSWORD = 1;
    private static final String HYBRID_ALIAS = "proxy-hybrid";
    private static final Logger LOGGER = Logger.getLogger(ClientApplication.class.getName());
    private AuthenticationService authentication;
    private ViewNavigator navigator;

    public static void main(String[] args)
    {
        launch(args);
    }

    @Override
    public void init()
    {
        List<String> arguments = getParameters().getRaw();
        if (arguments.size() == ARGUMENT_COUNT)
        {
            prepareConnection(arguments);
        }
        else
        {
            LOGGER.severe("Configura los argumentos de inicio con los almacenes TLS e híbrido, el host y el puerto del proxy.");
        }
    }

    @Override
    public void start(Stage stage)
    {
        if (authentication != null)
        {
            navigator = new ViewNavigator(stage, authentication);
            navigator.start();
        }
        else
        {
            Alert alert = new Alert(Alert.AlertType.ERROR);
            alert.setTitle("SecureVault");
            alert.setHeaderText("No fue posible iniciar el cliente");
            alert.setContentText("Verifica los argumentos, los almacenes de confianza y el perfil protegido CLIENT.");
            alert.showAndWait();
            Platform.exit();
        }
    }

    @Override
    public void stop()
    {
        if (navigator != null)
        {
            navigator.close();
        }
    }

    private void prepareConnection(List<String> arguments)
    {
        InetSocketAddress address = new NetworkConfiguration()
            .parseAddress(arguments.get(2), arguments.get(3)).orElse(null);
        if (address != null)
        {
            Optional<WindowsCredentialStore> configured = WindowsCredentialStore.open(Profile.CLIENT);
            if (configured.isPresent())
            {
                try (WindowsCredentialStore credentials = configured.get())
                {
                    prepareAuthentication(arguments, credentials, address);
                }
            }
        }
    }

    private void prepareAuthentication(List<String> arguments, WindowsCredentialStore credentials,
        InetSocketAddress address)
    {
        try
        {
            ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader();
            SSLContext context = reader.readClientContext(Paths.get(arguments.get(0)),
                credentials.password(TLS_TRUST_PASSWORD));
            PublicKey proxyKey = reader.readPublicKey(Paths.get(arguments.get(1)), HYBRID_ALIAS,
                credentials.password(HYBRID_TRUST_PASSWORD));
            SecureClient client = new SecureClient(context, proxyKey, address);
            authentication = new AuthenticationService(client);
        }
        catch (CryptographyException exception)
        {
            LOGGER.severe("No fue posible preparar la comunicación segura del cliente.");
        }
        catch (InvalidPathException exception)
        {
            LOGGER.severe("Una ruta de almacén del cliente no es válida.");
        }
    }
}
