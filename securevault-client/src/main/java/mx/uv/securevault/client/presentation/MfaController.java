package mx.uv.securevault.client.presentation;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import mx.uv.securevault.client.service.AuthenticationService;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;

public final class MfaController
{
    private static final int KEYPAD_COLUMNS = 3;
    private static final int DIGIT_COUNT = 10;
    private static final int CLEAR_POSITION = 9;
    private static final int DELETE_POSITION = 11;
    private static final String MASK = "●";
    private final ViewNavigator navigator;
    private final AuthenticationService authentication;
    private final String username;
    private final char[] code = new char[AuthenticationProtocol.MFA_CODE_LENGTH];
    private final List<Label> slots = new ArrayList<Label>();
    private final BooleanProperty codeReady = new SimpleBooleanProperty(false);
    private int enteredDigits;
    @FXML private HBox codeSlots;
    @FXML private GridPane keypad;
    @FXML private Button verifyButton;
    @FXML private Button backButton;
    @FXML private Label messageLabel;
    @FXML private ProgressIndicator progressIndicator;

    public MfaController(ViewNavigator navigator, AuthenticationService authentication, String username)
    {
        this.navigator = navigator;
        this.authentication = authentication;
        this.username = username;
    }

    @FXML
    private void initialize()
    {
        createSlots();
        createKeypad();
        keypad.disableProperty().bind(navigator.busyProperty());
        backButton.disableProperty().bind(navigator.busyProperty());
        progressIndicator.visibleProperty().bind(navigator.busyProperty());
        progressIndicator.managedProperty().bind(progressIndicator.visibleProperty());
        verifyButton.disableProperty().bind(navigator.busyProperty().or(codeReady.not()));
        updateSlots();
    }

    private void createSlots()
    {
        for (int index = 0; index < code.length; index++)
        {
            Label slot = new Label();
            slot.getStyleClass().add("code-slot");
            slot.setAccessibleText("Posición " + (index + 1));
            slots.add(slot);
            codeSlots.getChildren().add(slot);
        }
    }

    private void createKeypad()
    {
        List<Integer> digits = new ArrayList<Integer>();
        for (int digit = 0; digit < DIGIT_COUNT; digit++)
        {
            digits.add(digit);
        }
        Collections.shuffle(digits, new SecureRandom());
        int digitIndex = 0;
        for (int position = 0; position <= DELETE_POSITION; position++)
        {
            Button button = new Button();
            button.getStyleClass().add("keypad-button");
            button.setMaxWidth(Double.MAX_VALUE);
            if (position == CLEAR_POSITION)
            {
                button.setText("Limpiar");
                button.setOnAction(event -> clearCode());
            }
            else if (position == DELETE_POSITION)
            {
                button.setText("⌫");
                button.setAccessibleText("Borrar último dígito");
                button.setOnAction(event -> deleteDigit());
            }
            else
            {
                int digit = digits.get(digitIndex);
                digitIndex++;
                button.setText(Integer.toString(digit));
                button.setOnAction(event -> appendDigit(digit));
            }
            keypad.add(button, position % KEYPAD_COLUMNS, position / KEYPAD_COLUMNS);
        }
    }

    private void appendDigit(int digit)
    {
        if (enteredDigits < code.length && !navigator.busyProperty().get())
        {
            code[enteredDigits] = (char) ('0' + digit);
            enteredDigits++;
            updateSlots();
        }
    }

    private void deleteDigit()
    {
        if (enteredDigits > 0)
        {
            enteredDigits--;
            code[enteredDigits] = '\0';
            updateSlots();
        }
    }

    void clearCode()
    {
        Arrays.fill(code, '\0');
        enteredDigits = 0;
        updateSlots();
    }

    private void updateSlots()
    {
        for (int index = 0; index < slots.size(); index++)
        {
            Label slot = slots.get(index);
            if (index < enteredDigits)
            {
                slot.setText(MASK);
            }
            else
            {
                slot.setText("");
            }
        }
        codeReady.set(enteredDigits == code.length);
    }

    @FXML
    private void handleVerify()
    {
        if (enteredDigits == code.length && !navigator.busyProperty().get())
        {
            ReadOnceSecret secret = new ReadOnceSecret(code);
            clearCode();
            messageLabel.setText("Verificando código…");
            navigator.execute(() -> authentication.verifyMfa(secret), this::finishVerification);
        }
    }

    @FXML
    private void handleBack()
    {
        clearCode();
        navigator.showLogin("");
    }

    private void finishVerification(ResultCode status)
    {
        if (status == ResultCode.SUCCESS)
        {
            navigator.showWorkspace(username);
        }
        else if (status == ResultCode.AUTHENTICATION_FAILED || status == ResultCode.INVALID_REQUEST
            || status == ResultCode.INVALID_TOKEN)
        {
            navigator.showLogin("El código de verificación es incorrecto o ha caducado. Inicia sesión nuevamente.");
        }
        else if (status == ResultCode.RATE_LIMITED)
        {
            navigator.showLogin("Demasiados intentos. Espera antes de iniciar sesión nuevamente.");
        }
        else
        {
            navigator.showLogin("No fue posible confirmar la identidad. Inicia sesión nuevamente.");
        }
    }
}
