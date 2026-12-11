package mx.uv.securevault.client.presentation;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.Locale;
import java.util.logging.Logger;
import javafx.animation.PauseTransition;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.scene.control.TableView;
import javafx.scene.control.TableColumn;
import mx.uv.securevault.client.service.DecisionCredentials;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderSubmission;
import mx.uv.securevault.domain.primitives.OrderId;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.PasswordField;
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
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.client.service.OrderFiles;
import mx.uv.securevault.domain.order.OrderDetails;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.primitives.Beneficiary;
import mx.uv.securevault.domain.primitives.Money;
import mx.uv.securevault.domain.primitives.OrderDescription;

public final class WorkspaceController
{
    private static final int MESSAGE_SECONDS = 8;
    private static final int MAX_STORE_PASSWORD_LENGTH = 128;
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
    @FXML private AuditWorkspaceController auditViewController;
    @FXML private TextField beneficiaryField;
    @FXML private TextField amountField;
    @FXML private TextArea descriptionField;
    @FXML private Label documentLabel;
    @FXML private Label signingLabel;
    @FXML private VBox documentDropArea;
    @FXML private Button removeDocumentButton;
    @FXML private TableView<OrderId> pendingOrdersTable;
    @FXML private TableColumn<OrderId, String> pendingIdColumn;
    @FXML private TableColumn<OrderId, String> pendingStatusColumn;
    @FXML private Button reviewButton;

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
        authorizerPane.disableProperty().bind(navigator.busyProperty());
        auditorPane.disableProperty().bind(navigator.busyProperty());
        removeDocumentButton.setDisable(true);
        messageTimeout.setOnFinished(event -> clearMessage());
        if (role == Role.OPERATOR)
        {
            configureOrderFields();
        }
        else if (role == Role.AUTHORIZER)
        {
            configurePendingOrders();
        }
        else if (role == Role.AUDITOR)
        {
            auditViewController.configure(navigator);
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

    private void configurePendingOrders()
    {
        pendingIdColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(cell.getValue().getValue().toString()));
        pendingStatusColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper("Pendiente de revisión"));
        reviewButton.disableProperty().bind(pendingOrdersTable.getSelectionModel().selectedItemProperty().isNull());
    }

    @FXML
    private void handleRefreshOrders()
    {
        pendingOrdersTable.getItems().clear();
        showMessage("Consultando órdenes pendientes…");
        navigator.listPendingOrders(this::finishRefreshOrders);
    }

    private void finishRefreshOrders(ResultCode status)
    {
        if (status == ResultCode.SUCCESS)
        {
            pendingOrdersTable.getItems().setAll(navigator.getPendingOrders());
            showMessage("Órdenes pendientes consultadas. Selecciona una para verificar su detalle.");
        }
        else
        {
            showAuthorizationError(status);
        }
    }

    @FXML
    private void handleReviewOrder()
    {
        OrderId id = pendingOrdersTable.getSelectionModel().getSelectedItem();
        if (id != null)
        {
            showMessage("Verificando la orden y el documento…");
            navigator.reviewOrder(id, this::finishReviewOrder);
        }
    }

    private void finishReviewOrder(ResultCode status)
    {
        if (status == ResultCode.SUCCESS)
        {
            OrderSubmission reviewed = navigator.getReviewedOrder();
            if (reviewed != null)
            {
                reviewDecision(reviewed);
            }
        }
        else
        {
            showAuthorizationError(status);
        }
    }

    private void reviewDecision(OrderSubmission reviewed)
    {
        OrderStatus choice = null;
        DecisionCredentials credentials = null;
        navigator.suspendSessionChecks();
        try
        {
            choice = new OrderReviewDialog().show(usernameLabel.getScene().getWindow(), reviewed);
            if (choice != null)
            {
                credentials = requestDecisionCredentials();
            }
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió preparar la decisión de la orden.");
            showError("No fue posible preparar la decisión.");
        }
        finally
        {
            navigator.resumeSessionChecks();
        }
        if (credentials != null)
        {
            showMessage("Firmando y registrando decisión…");
            navigator.decideOrder(choice, credentials, this::finishDecision);
        }
        else
        {
            navigator.clearReviewedOrder();
        }
    }

    private DecisionCredentials requestDecisionCredentials()
    {
        DecisionCredentials credentials = null;
        ReadOnceSecret password = null;
        ReadOnceSecret code = null;
        try
        {
            File store = chooseSigningStore();
            if (store != null)
            {
                password = requestSigningPassword();
                if (password != null)
                {
                    code = new MfaCodeDialog().show(usernameLabel.getScene().getWindow());
                    if (code != null)
                    {
                        credentials = new DecisionCredentials(store.toPath(), password, code);
                    }
                }
            }
        }
        catch (SecurityException exception)
        {
            LOGGER.warning("No se permitió acceder a las credenciales de firma.");
            showError("No fue posible preparar las credenciales de firma.");
        }
        finally
        {
            if (credentials == null)
            {
                if (password != null)
                {
                    password.close();
                }
                if (code != null)
                {
                    code.close();
                }
            }
        }
        return credentials;
    }

    private void finishDecision(ResultCode status)
    {
        navigator.clearReviewedOrder();
        if (status == ResultCode.SUCCESS)
        {
            pendingOrdersTable.getItems().remove(pendingOrdersTable.getSelectionModel().getSelectedItem());
            showMessage("Decisión registrada correctamente.");
        }
        else
        {
            showAuthorizationError(status);
        }
    }

    private void showAuthorizationError(ResultCode status)
    {
        if (status == ResultCode.INVALID_TOKEN)
        {
            navigator.showLogin("La sesión terminó. Inicia sesión nuevamente.");
        }
        else if (status == ResultCode.INTEGRITY_REJECTED)
        {
            showError("No se pudo comprobar la integridad de la orden o su firma. No se registró ninguna decisión.");
        }
        else if (status == ResultCode.AUTHENTICATION_FAILED)
        {
            showError("El código de verificación es incorrecto, ha caducado o ya se utilizó. Revisa la orden nuevamente.");
        }
        else if (status == ResultCode.RATE_LIMITED)
        {
            showError("Demasiados intentos. Espera un minuto antes de volver a intentarlo.");
        }
        else if (status == ResultCode.NOT_FOUND || status == ResultCode.CONFLICT)
        {
            showError("La orden ya no está pendiente o fue modificada. Actualiza la lista.");
        }
        else if (status == ResultCode.FORBIDDEN)
        {
            showError("No tienes permiso para realizar esta operación.");
        }
        else if (status == ResultCode.INVALID_REQUEST)
        {
            showError("Revisa la llave de firma y sus datos antes de volver a intentarlo.");
        }
        else
        {
            showError("No se pudo confirmar la operación. Actualiza las órdenes antes de volver a intentarlo.");
        }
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
        File selected = chooseSigningStore();
        if (selected != null)
        {
            signingStore = selected;
            signingLabel.setText(signingStore.getName());
            showMessage("Archivo de firma seleccionado.");
        }
    }

    private File chooseSigningStore()
    {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Seleccionar almacén de firma digital");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Almacenes PKCS12", "*.p12", "*.P12"));
        File selected = chooser.showOpenDialog(usernameLabel.getScene().getWindow());
        if (selected != null && (!hasExtension(selected, SIGNING_EXTENSION)
            || !Files.isRegularFile(selected.toPath(), LinkOption.NOFOLLOW_LINKS)))
        {
            showError("Selecciona un archivo PKCS12 válido para la firma.");
            selected = null;
        }
        return selected;
    }

    @FXML
    private void handleRegister()
    {
        OrderDetails details = OrderDetails.create(Money.create(amountField.getText()),
            Beneficiary.create(beneficiaryField.getText()), OrderDescription.create(descriptionField.getText()));
        if (details == null)
        {
            showError("Completa el beneficiario, el monto y la descripción con datos válidos.");
        }
        else if (document == null || signingStore == null)
        {
            showError("Selecciona el documento de respaldo y la llave de firma.");
        }
        else
        {
            ReadOnceSecret password = requestSigningPassword();
            if (password != null)
            {
                OrderFiles files = new OrderFiles(document.toPath(), signingStore.toPath(), password);
                showMessage("Registrando orden…");
                navigator.registerOrder(details, files, this::finishRegistration);
            }
        }
    }

    private ReadOnceSecret requestSigningPassword()
    {
        Dialog<ButtonType> dialog = new Dialog<ButtonType>();
        dialog.initOwner(usernameLabel.getScene().getWindow());
        dialog.setTitle("Firma digital");
        dialog.setHeaderText("Introduce la contraseña del almacén de firma");
        PasswordField field = new PasswordField();
        field.setPromptText("Contraseña");
        field.setTextFormatter(new TextFormatter<String>(this::filterSigningPassword));
        dialog.getDialogPane().setContent(field);
        dialog.getDialogPane().getButtonTypes().addAll(ButtonType.OK, ButtonType.CANCEL);
        Button confirm = (Button) dialog.getDialogPane().lookupButton(ButtonType.OK);
        confirm.disableProperty().bind(field.textProperty().isEmpty());
        ButtonType decision = dialog.showAndWait().orElse(ButtonType.CANCEL);
        ReadOnceSecret password = null;
        if (decision == ButtonType.OK)
        {
            password = new ReadOnceSecret(field.getText().toCharArray());
        }
        field.clear();
        return password;
    }

    private TextFormatter.Change filterSigningPassword(TextFormatter.Change change)
    {
        TextFormatter.Change accepted = null;
        if (change.getControlNewText().length() <= MAX_STORE_PASSWORD_LENGTH)
        {
            accepted = change;
        }
        return accepted;
    }

    private void finishRegistration(ResultCode status)
    {
        if (status == ResultCode.SUCCESS)
        {
            handleClear();
            showMessage("Orden registrada correctamente. Pendiente de autorización.");
        }
        else if (status == ResultCode.INVALID_TOKEN)
        {
            navigator.showLogin("La sesión terminó. Inicia sesión nuevamente.");
        }
        else if (status == ResultCode.INVALID_REQUEST)
        {
            showError("Revisa los datos, el documento PDF y la contraseña de la llave de firma.");
        }
        else if (status == ResultCode.INTEGRITY_REJECTED)
        {
            showError("No se pudo verificar la firma o la integridad de la orden.");
        }
        else if (status == ResultCode.FORBIDDEN)
        {
            showError("No tienes permiso para registrar esta orden.");
        }
        else if (status == ResultCode.CONFLICT)
        {
            showError("La orden ya existe. Consulta su estado antes de repetir la operación.");
        }
        else
        {
            showError("No se confirmó el registro. Consulta con el responsable antes de repetir la operación.");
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
                    showMessage("Documento seleccionado.");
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
