package mx.uv.securevault.client.presentation;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Window;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;

public final class MfaCodeDialog
{
    private static final int KEYPAD_COLUMNS = 3;
    private static final int DIGIT_COUNT = 10;
    private static final int CLEAR_POSITION = 9;
    private static final int DELETE_POSITION = 11;
    private static final int KEYPAD_WIDTH = 92;
    private static final int SPACING = 8;
    private static final String MASK = "●";
    private final char[] code = new char[AuthenticationProtocol.MFA_CODE_LENGTH];
    private final List<Label> slots = new ArrayList<Label>();
    private final Dialog<ButtonType> dialog = new Dialog<ButtonType>();
    private Button confirm;
    private int enteredDigits;

    public ReadOnceSecret show(Window owner)
    {
        dialog.initOwner(owner);
        dialog.setTitle("Verificación de la decisión");
        dialog.setHeaderText("Introduce un código nuevo de tu aplicación de autenticación.");
        dialog.getDialogPane().getStylesheets().addAll(owner.getScene().getStylesheets());
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        confirm = (Button) dialog.getDialogPane().lookupButton(ButtonType.OK);
        confirm.getStyleClass().add("primary-button");
        VBox content = new VBox(SPACING, createSlots(), createKeypad());
        content.setAlignment(Pos.CENTER);
        dialog.getDialogPane().setContent(content);
        updateSlots();
        ButtonType selected = dialog.showAndWait().orElse(ButtonType.CANCEL);
        ReadOnceSecret secret = null;
        if (selected == ButtonType.OK && enteredDigits == code.length)
        {
            secret = new ReadOnceSecret(code);
        }
        clearCode();
        return secret;
    }

    private HBox createSlots()
    {
        HBox row = new HBox(SPACING);
        row.setAlignment(Pos.CENTER);
        for (int index = 0; index < code.length; index++)
        {
            Label slot = new Label();
            slot.getStyleClass().add("code-slot");
            slot.setAccessibleText("Posición " + (index + 1));
            slots.add(slot);
            row.getChildren().add(slot);
        }
        return row;
    }

    private GridPane createKeypad()
    {
        GridPane keypad = new GridPane();
        keypad.setAlignment(Pos.CENTER);
        keypad.setHgap(SPACING);
        keypad.setVgap(SPACING);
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
            button.setPrefWidth(KEYPAD_WIDTH);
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
        return keypad;
    }

    private void appendDigit(int digit)
    {
        if (enteredDigits < code.length)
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

    private void clearCode()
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
            slot.setText("");
            if (index < enteredDigits)
            {
                slot.setText(MASK);
            }
        }
        confirm.setDisable(enteredDigits != code.length);
    }
}
