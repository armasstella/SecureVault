package mx.uv.securevault.client.presentation;

import java.util.regex.Pattern;
import javafx.animation.PauseTransition;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextField;
import javafx.scene.control.TextFormatter;
import javafx.util.Duration;
import mx.uv.securevault.client.service.AuthenticationService;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.domain.primitives.Username;

public final class LoginController
{
    private static final int MAX_USERNAME_LENGTH = 32;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final int MESSAGE_SECONDS = 8;
    private static final Pattern USERNAME_INPUT = Pattern.compile("(?:[a-z][a-z0-9_]*)?");
    private static final String ERROR_STYLE = "feedback-error";
    private final ViewNavigator navigator;
    private final AuthenticationService authentication;
    private final String initialMessage;
    private final PauseTransition messageTimeout = new PauseTransition(Duration.seconds(MESSAGE_SECONDS));
    @FXML private TextField usernameField;
    @FXML private PasswordField passwordField;
    @FXML private Button loginButton;
    @FXML private Label messageLabel;
    @FXML private ProgressIndicator progressIndicator;

    public LoginController(ViewNavigator navigator, AuthenticationService authentication, String initialMessage)
    {
        this.navigator = navigator;
        this.authentication = authentication;
        this.initialMessage = initialMessage;
    }

    @FXML
    private void initialize()
    {
        usernameField.setTextFormatter(new TextFormatter<String>(this::filterUsername));
        passwordField.setTextFormatter(new TextFormatter<String>(this::filterPassword));
        usernameField.disableProperty().bind(navigator.busyProperty());
        passwordField.disableProperty().bind(navigator.busyProperty());
        loginButton.disableProperty().bind(navigator.busyProperty());
        progressIndicator.visibleProperty().bind(navigator.busyProperty());
        progressIndicator.managedProperty().bind(progressIndicator.visibleProperty());
        messageTimeout.setOnFinished(event -> clearMessage());
        usernameField.textProperty().addListener((observable, previous, current) -> clearMessage());
        passwordField.textProperty().addListener((observable, previous, current) -> clearMessage());
        if (!initialMessage.isEmpty())
        {
            showMessage(initialMessage, false);
        }
    }

    @FXML
    private void handleLogin()
    {
        if (!navigator.busyProperty().get())
        {
            String username = usernameField.getText();
            if (username.isEmpty())
            {
                showMessage("Introduce tu nombre de usuario.", true);
                usernameField.requestFocus();
            }
            else if (!Username.isValid(username))
            {
                showMessage("Introduce un nombre de usuario válido (3 a 32 caracteres).", true);
                usernameField.requestFocus();
            }
            else if (passwordField.getLength() == 0)
            {
                showMessage("Introduce tu contraseña.", true);
                passwordField.requestFocus();
            }
            else
            {
                ReadOnceSecret password = new ReadOnceSecret(passwordField.getText().toCharArray());
                passwordField.clear();
                clearMessage();
                messageLabel.setText("Verificando credenciales…");
                navigator.execute(() -> authentication.login(username, password), status -> finishLogin(status, username));
            }
        }
    }

    void clearPassword()
    {
        passwordField.clear();
        clearMessage();
    }

    private TextFormatter.Change filterUsername(TextFormatter.Change change)
    {
        TextFormatter.Change accepted = null;
        String username = change.getControlNewText();
        if (username.length() <= MAX_USERNAME_LENGTH && USERNAME_INPUT.matcher(username).matches())
        {
            accepted = change;
        }
        else
        {
            showMessage("Usa minúsculas, números y guion bajo; comienza con una letra (máximo 32).", true);
        }
        return accepted;
    }

    private TextFormatter.Change filterPassword(TextFormatter.Change change)
    {
        TextFormatter.Change accepted = null;
        if (change.getControlNewText().length() > MAX_PASSWORD_LENGTH)
        {
            showMessage("La contraseña admite hasta 128 caracteres.", true);
        }
        else if (containsControlCharacters(change.getText()))
        {
            showMessage("La contraseña no admite caracteres de control.", true);
        }
        else
        {
            accepted = change;
        }
        return accepted;
    }

    private boolean containsControlCharacters(String text)
    {
        boolean containsControl = false;
        for (int index = 0; index < text.length() && !containsControl; index++)
        {
            containsControl = Character.isISOControl(text.charAt(index));
        }
        return containsControl;
    }

    private void showMessage(String message, boolean error)
    {
        clearMessage();
        if (error)
        {
            messageLabel.getStyleClass().add(ERROR_STYLE);
        }
        messageLabel.setText(message);
        messageTimeout.playFromStart();
    }

    private void clearMessage()
    {
        messageTimeout.stop();
        messageLabel.getStyleClass().remove(ERROR_STYLE);
        messageLabel.setText("");
    }

    private void finishLogin(ResultCode status, String username)
    {
        if (status == ResultCode.MFA_REQUIRED)
        {
            navigator.showMfa(username);
        }
        else if (status == ResultCode.AUTHENTICATION_FAILED || status == ResultCode.INVALID_REQUEST)
        {
            showMessage("Usuario o contraseña incorrectos.", true);
            passwordField.requestFocus();
        }
        else if (status == ResultCode.RATE_LIMITED)
        {
            showMessage("Demasiados intentos. Intenta nuevamente en un minuto.", true);
        }
        else
        {
            showMessage("No fue posible iniciar sesión. Intenta nuevamente más tarde.", true);
            passwordField.requestFocus();
        }
    }
}
