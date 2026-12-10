package mx.uv.securevault.client.presentation;

import java.io.IOException;
import java.util.List;
import mx.uv.securevault.client.service.DecisionCredentials;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.primitives.OrderId;
import java.net.URL;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.logging.Logger;
import java.util.logging.Level;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyBooleanProperty;
import javafx.beans.property.ReadOnlyBooleanWrapper;
import javafx.concurrent.Task;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.stage.Stage;
import javafx.stage.WindowEvent;
import javafx.util.Duration;
import mx.uv.securevault.client.service.AuthenticationService;
import mx.uv.securevault.client.service.AuditReport;
import mx.uv.securevault.client.service.OrderFiles;
import mx.uv.securevault.domain.order.OrderDetails;
import mx.uv.securevault.contracts.protocol.ResultCode;

public final class ViewNavigator
{
    private static final int WINDOW_WIDTH = 1100;
    private static final int WINDOW_HEIGHT = 700;
    private static final int MIN_WIDTH = 940;
    private static final int MIN_HEIGHT = 620;
    private static final int SESSION_CHECK_SECONDS = 30;
    private static final Logger LOGGER = Logger.getLogger(ViewNavigator.class.getName());
    private final Stage stage;
    private final AuthenticationService authentication;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ReadOnlyBooleanWrapper busy = new ReadOnlyBooleanWrapper(false);
    private final Timeline sessionCheck;
    private LoginController login;
    private MfaController mfa;
    private WorkspaceController workspace;

    public ViewNavigator(Stage stage, AuthenticationService authentication)
    {
        this.stage = stage;
        this.authentication = authentication;
        sessionCheck = new Timeline(new KeyFrame(Duration.seconds(SESSION_CHECK_SECONDS), event -> checkSession()));
        sessionCheck.setCycleCount(Timeline.INDEFINITE);
    }

    public void start()
    {
        stage.setTitle("SecureVault");
        stage.setMinWidth(MIN_WIDTH);
        stage.setMinHeight(MIN_HEIGHT);
        stage.setOnCloseRequest(this::handleClose);
        showLogin("");
        if (stage.getScene() != null)
        {
            stage.show();
        }
    }

    public ReadOnlyBooleanProperty busyProperty()
    {
        ReadOnlyBooleanProperty property = busy.getReadOnlyProperty();
        return property;
    }

    public void showLogin(String message)
    {
        sessionCheck.stop();
        clearInputs();
        workspace = null;
        authentication.cancelChallenge();
        login = new LoginController(this, authentication, message);
        show("LoginView.fxml", login);
    }

    public void showMfa(String username)
    {
        clearInputs();
        mfa = new MfaController(this, authentication, username);
        show("MfaView.fxml", mfa);
    }

    public void showWorkspace(String username)
    {
        clearInputs();
        workspace = new WorkspaceController(this, authentication.getRole(), username);
        if (show("WorkspaceView.fxml", workspace))
        {
            sessionCheck.playFromStart();
        }
    }

    public void execute(Supplier<ResultCode> operation, Consumer<ResultCode> completion)
    {
        if (!busy.get())
        {
            busy.set(true);
            Task<ResultCode> task = new Task<ResultCode>()
            {
                @Override
                protected ResultCode call()
                {
                    ResultCode status = operation.get();
                    return status;
                }
            };
            task.setOnSucceeded(event -> complete(completion, task.getValue()));
            task.setOnFailed(event -> handleFailure(completion));
            worker.execute(task);
        }
    }

    public void registerOrder(OrderDetails details, OrderFiles files, Consumer<ResultCode> completion)
    {
        if (busy.get() || workspace == null)
        {
            files.close();
            completion.accept(ResultCode.INVALID_REQUEST);
        }
        else
        {
            execute(() -> authentication.registerOrder(details, files), completion);
        }
    }

    public void listPendingOrders(Consumer<ResultCode> completion)
    {
        execute(authentication::listPendingOrders, completion);
    }

    public void reviewOrder(OrderId id, Consumer<ResultCode> completion)
    {
        execute(() -> authentication.reviewOrder(id), completion);
    }

    public void decideOrder(OrderStatus choice, DecisionCredentials credentials, Consumer<ResultCode> completion)
    {
        if (busy.get() || workspace == null)
        {
            credentials.close();
            completion.accept(ResultCode.INVALID_REQUEST);
        }
        else
        {
            execute(() -> authentication.decideOrder(choice, credentials), completion);
        }
    }

    public List<OrderId> getPendingOrders()
    {
        List<OrderId> orders = authentication.getPendingOrders();
        return orders;
    }

    public OrderSubmission getReviewedOrder()
    {
        OrderSubmission reviewed = authentication.getReviewedOrder();
        return reviewed;
    }

    public void clearReviewedOrder()
    {
        authentication.clearReviewedOrder();
    }

    public void audit(boolean verify, Consumer<ResultCode> completion)
    {
        execute(() -> authentication.audit(verify), completion);
    }

    public AuditReport getAuditReport()
    {
        AuditReport report = authentication.getAuditReport();
        return report;
    }

    public void suspendSessionChecks()
    {
        sessionCheck.stop();
    }

    public void resumeSessionChecks()
    {
        if (workspace != null)
        {
            sessionCheck.playFromStart();
        }
    }

    public void logout()
    {
        execute(authentication::logout, this::finishLogout);
    }

    public void close()
    {
        sessionCheck.stop();
        clearInputs();
        worker.shutdown();
        authentication.discardLocalSession();
    }

    private void complete(Consumer<ResultCode> completion, ResultCode status)
    {
        busy.set(false);
        completion.accept(status);
    }

    private void handleFailure(Consumer<ResultCode> completion)
    {
        LOGGER.severe("No fue posible completar una operación del cliente.");
        complete(completion, ResultCode.INTERNAL_ERROR);
    }

    private boolean show(String view, Object controller)
    {
        boolean loaded = false;
        URL location = ViewNavigator.class.getResource(view);
        URL stylesheet = ViewNavigator.class.getResource("SecureVault.css");
        if (location != null && stylesheet != null)
        {
            try
            {
                FXMLLoader loader = new FXMLLoader(location);
                loader.setController(controller);
                Parent root = loader.load();
                if (stage.getScene() == null)
                {
                    Scene scene = new Scene(root, WINDOW_WIDTH, WINDOW_HEIGHT);
                    scene.getStylesheets().add(stylesheet.toExternalForm());
                    stage.setScene(scene);
                }
                else
                {
                    stage.getScene().setRoot(root);
                }
                loaded = true;
            }
            catch (IOException exception)
            {
                LOGGER.log(Level.SEVERE, "No fue posible cargar la vista " + view, exception);
            }
        }
        else
        {
            LOGGER.severe("No se encontró un recurso de presentación de SecureVault.");
        }
        if (!loaded)
        {
            login = null;
            mfa = null;
            Alert alert = new Alert(Alert.AlertType.ERROR);
            alert.setTitle("SecureVault");
            alert.setHeaderText("No fue posible abrir la pantalla");
            alert.setContentText("Verifica los recursos FXML de la aplicación.");
            alert.showAndWait();
            requestExit();
        }
        return loaded;
    }

    private void clearInputs()
    {
        if (login != null)
        {
            login.clearPassword();
            login = null;
        }
        if (mfa != null)
        {
            mfa.clearCode();
            mfa = null;
        }
    }

    private void checkSession()
    {
        if (workspace != null && !busy.get())
        {
            execute(authentication::checkSession, this::finishSessionCheck);
        }
    }

    private void finishSessionCheck(ResultCode status)
    {
        if (status == ResultCode.INVALID_TOKEN)
        {
            showLogin("La sesión terminó. Inicia sesión nuevamente.");
        }
        else if (status != ResultCode.SUCCESS && workspace != null)
        {
            workspace.showMessage("No fue posible confirmar la sesión con el servidor.");
        }
    }

    private void finishLogout(ResultCode status)
    {
        if (status == ResultCode.SUCCESS)
        {
            showLogin("Sesión cerrada correctamente.");
        }
        else if (status == ResultCode.INVALID_TOKEN)
        {
            showLogin("La sesión ya no está vigente.");
        }
        else if (workspace != null)
        {
            workspace.showMessage("No se confirmó el cierre de sesión. Intenta nuevamente.");
        }
    }

    private void handleClose(WindowEvent event)
    {
        event.consume();
        if (!busy.get())
        {
            requestExit();
        }
    }

    private void requestExit()
    {
        clearInputs();
        if (authentication.hasSession())
        {
            execute(authentication::logout, this::finishExit);
        }
        else
        {
            Platform.exit();
        }
    }

    private void finishExit(ResultCode status)
    {
        if (status == ResultCode.SUCCESS || status == ResultCode.INVALID_TOKEN)
        {
            Platform.exit();
        }
        else
        {
            Alert alert = new Alert(Alert.AlertType.CONFIRMATION);
            alert.setTitle("SecureVault");
            alert.setHeaderText("No se confirmó la revocación");
            alert.setContentText("Si cierras ahora, el token puede seguir vigente hasta caducar. ¿Cerrar solo el cliente?");
            ButtonType decision = alert.showAndWait().orElse(ButtonType.CANCEL);
            if (decision == ButtonType.OK)
            {
                authentication.discardLocalSession();
                Platform.exit();
            }
        }
    }
}
