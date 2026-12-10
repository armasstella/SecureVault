package mx.uv.securevault.client.presentation;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.Locale;
import java.util.logging.Logger;
import javafx.animation.PauseTransition;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.control.TextFormatter;
import javafx.scene.input.DragEvent;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.util.Duration;
import mx.uv.securevault.contracts.protocol.ProtocolLimits;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;

public final class WorkspaceController
{
    private static final int MESSAGE_SECONDS = 8;
    private static final String ERROR_STYLE = "feedback-error";
    private static final String DOCUMENT_EXTENSION = ".pdf";
    private static final String SIGNING_EXTENSION = ".p12";
    private static final Logger LOGGER = Logger.getLogger(WorkspaceController.class.getName());
    private final ViewNavigator navigator;
    private final Role role;
    private final String username;
    private final PauseTransition messageTimeout = new PauseTransition(Duration.seconds(MESSAGE_SECONDS));
    private File document;
    private File signingStore;
    @FXML private Label usernameLabel;
    @FXML private Label messageLabel;
    @FXML private Button logoutButton;
    @FXML private VBox operatorPane;
    @FXML private VBox authorizerPane;
    @FXML private VBox auditorPane;
    @FXML private TextField beneficiaryField;
    @FXML private TextField amountField;
    @FXML private TextArea descriptionField;
    @FXML private Label documentLabel;
    @FXML private Label signingLabel;
    @FXML private VBox documentDropArea;
    @FXML private Button removeDocumentButton;

    public WorkspaceController(ViewNavigator navigator, Role role, String username)
    {
        this.navigator = navigator;
        this.role = role;
        this.username = username;
    }

    @FXML
    private void initialize()
    {
        usernameLabel.setText(username);
        logoutButton.disableProperty().bind(navigator.busyProperty());
        setPane(operatorPane, role == Role.OPERATOR);
        setPane(authorizerPane, role == Role.AUTHORIZER);
        setPane(auditorPane, role == Role.AUDITOR);
        operatorPane.disableProperty().bind(navigator.busyProperty());
        removeDocumentButton.setDisable(true);
        messageTimeout.setOnFinished(event -> clearMessage());
        if (role == Role.OPERATOR)
        {
            configureOrderFields();
        }
    }

    public void showMessage(String message)
    {
        clearMessage();
        messageLabel.setText(message);
        messageTimeout.playFromStart();
    }

    private void showError(String message)
    {
        showMessage(message);
        messageLabel.getStyleClass().add(ERROR_STYLE);
    }

    private void clearMessage()
    {
        messageTimeout.stop();
        messageLabel.getStyleClass().remove(ERROR_STYLE);
        messageLabel.setText("");
    }

    private void configureOrderFields()
    {
        beneficiaryField.setTextFormatter(new TextFormatter<String>(this::filterBeneficiary));
        amountField.setTextFormatter(new TextFormatter<String>(this::filterAmount));
        descriptionField.setTextFormatter(new TextFormatter<String>(this::filterDescription));
        beneficiaryField.textProperty().addListener((observable, previous, current) -> clearMessage());
        amountField.textProperty().addListener((observable, previous, current) -> clearMessage());
        descriptionField.textProperty().addListener((observable, previous, current) -> clearMessage());
        amountField.focusedProperty().addListener((observable, previous, focused) -> validateAmountOnExit(focused));
    }

    private TextFormatter.Change filterBeneficiary(TextFormatter.Change change)
    {
        TextFormatter.Change accepted = null;
        String beneficiary = change.getControlNewText();
        if (Beneficiary.acceptsInput(beneficiary))
        {
            accepted = change;
        }
        else
        {
            showError("Introduce un beneficiario con caracteres válidos (máximo 120 caracteres).");
        }
        return accepted;
    }

    private TextFormatter.Change filterAmount(TextFormatter.Change change)
    {
        TextFormatter.Change accepted = null;
        if (Money.acceptsInput(change.getControlNewText()))
        {
            accepted = change;
        }
        else
        {
            showError("Introduce un monto sin ceros iniciales innecesarios, con hasta 12 enteros y 2 decimales.");
        }
        return accepted;
    }

    private TextFormatter.Change filterDescription(TextFormatter.Change change)
    {
        TextFormatter.Change accepted = null;
        String description = change.getControlNewText();
        if (OrderDescription.acceptsInput(description))
        {
            accepted = change;
        }
        else
        {
            showError("La descripción admite texto y signos habituales, hasta 1000 caracteres.");
        }
        return accepted;
    }

    private void validateAmountOnExit(boolean focused)
    {
        String amount = amountField.getText();
        if (!focused && !amount.isEmpty() && Money.create(amount) == null)
        {
            showError("Introduce un monto mayor que cero y con decimales completos.");
        }
    }

    @FXML
    private void handleLogout()
    {
        showMessage("Cerrando sesión…");
        navigator.logout();
    }

    @FXML
    private void handleSelectDocument()
    {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar documento de respaldo");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Documentos PDF", "*.pdf", "*.PDF"));
        File selected = chooser.showOpenDialog(documentDropArea.getScene().getWindow());
        if (selected != null)
        {
            selectDocument(selected);
        }
    }

    @FXML
    private void handleDragOver(DragEvent event)
    {
        if (event.getDragboard().hasFiles() && event.getDragboard().getFiles().size() == 1)
        {
            event.acceptTransferModes(TransferMode.COPY);
        }
        event.consume();
    }

    @FXML
    private void handleDrop(DragEvent event)
    {
        boolean accepted = false;
        if (event.getDragboard().hasFiles() && event.getDragboard().getFiles().size() == 1)
        {
            accepted = selectDocument(event.getDragboard().getFiles().get(0));
        }
        else
        {
            showError("Selecciona un solo documento PDF.");
        }
        event.setDropCompleted(accepted);
        event.consume();
    }

    @FXML
    private void handleRemoveDocument()
    {
        document = null;
        documentLabel.setText("Ningún archivo seleccionado");
        removeDocumentButton.setDisable(true);
    }

    @FXML
    private void handleSelectSigningStore()
    {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar almacén de firma digital");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Almacenes PKCS12", "*.p12", "*.P12"));
        File selected = chooser.showOpenDialog(signingLabel.getScene().getWindow());
        if (selected != null)
        {
            if (hasExtension(selected, SIGNING_EXTENSION) && Files.isRegularFile(selected.toPath(), LinkOption.NOFOLLOW_LINKS))
            {
                signingStore = selected;
                signingLabel.setText(signingStore.getName());
                showMessage("Archivo de firma seleccionado. Aún no se ha abierto el almacén.");
            }
            else
            {
                showError("Selecciona un archivo PKCS12 válido para la firma.");
            }
        }
    }

    @FXML
    private void handleClear()
    {
        beneficiaryField.clear();
        amountField.clear();
        descriptionField.clear();
        handleRemoveDocument();
        clearMessage();
    }

    private void setPane(VBox pane, boolean displayed)
    {
        pane.setVisible(displayed);
        pane.setManaged(displayed);
    }

    private boolean selectDocument(File selected)
    {
        boolean accepted = false;
        try
        {
            if (hasExtension(selected, DOCUMENT_EXTENSION) && Files.isRegularFile(selected.toPath(), LinkOption.NOFOLLOW_LINKS))
            {
                long size = Files.size(selected.toPath());
                if (size > 0 && size <= ProtocolLimits.MAX_DOCUMENT_BYTES)
                {
                    document = selected;
                    documentLabel.setText(document.getName());
                    removeDocumentButton.setDisable(false);
                    showMessage("Documento seleccionado. El contenido se validará al registrar la orden.");
                    accepted = true;
                }
            }
            if (!accepted)
            {
                showError("El documento debe ser PDF, no estar vacío y no superar 5 MiB.");
            }
        }
        catch (IOException exception)
        {
            LOGGER.warning("No fue posible consultar el tamaño del documento seleccionado.");
            showError("No fue posible acceder al documento seleccionado.");
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió acceder al documento seleccionado.");
            showError("No se pudo acceder al documento seleccionado.");
        }
        return accepted;
    }

    private boolean hasExtension(File file, String extension)
    {
        boolean valid = file.getName().toLowerCase(Locale.ROOT).endsWith(extension);
        return valid;
    }
}
