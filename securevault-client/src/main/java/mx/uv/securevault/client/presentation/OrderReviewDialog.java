package mx.uv.securevault.client.presentation;

import java.io.File;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.logging.Logger;
import javafx.event.ActionEvent;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonBar;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Dialog;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import mx.uv.securevault.domain.order.Order;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.domain.order.OrderSubmission;

public final class OrderReviewDialog
{
    private static final int DIALOG_WIDTH = 620;
    private static final int CENTS_SCALE = 2;
    private static final int SPACING = 10;
    private static final int DESCRIPTION_ROWS = 5;
    private static final String PDF_EXTENSION = ".pdf";
    private static final String DATE_FORMAT = "dd/MM/yyyy HH:mm:ss";
    private static final Logger LOGGER = Logger.getLogger(OrderReviewDialog.class.getName());

    public OrderStatus show(Window owner, OrderSubmission submission)
    {
        Dialog<ButtonType> dialog = new Dialog<ButtonType>();
        dialog.initOwner(owner);
        dialog.setTitle("Detalle de la orden");
        dialog.setHeaderText("Firma original y documento verificados por el servidor");
        dialog.getDialogPane().getStylesheets().addAll(owner.getScene().getStylesheets());
        dialog.getDialogPane().setPrefWidth(DIALOG_WIDTH);
        ButtonType approve = new ButtonType("Aprobar", ButtonBar.ButtonData.OK_DONE);
        ButtonType reject = new ButtonType("Rechazar", ButtonBar.ButtonData.OTHER);
        ButtonType save = new ButtonType("Guardar PDF", ButtonBar.ButtonData.OTHER);
        dialog.getDialogPane().getButtonTypes().addAll(save, reject, approve, ButtonType.CANCEL);
        Label feedback = new Label();
        feedback.setWrapText(true);
        dialog.getDialogPane().setContent(createContent(submission.getOrder(), feedback));
        Button export = (Button) dialog.getDialogPane().lookupButton(save);
        export.getStyleClass().add("secondary-button");
        export.addEventFilter(ActionEvent.ACTION, event -> {
            event.consume();
            saveDocument(owner, submission, feedback);
        });
        Button approveButton = (Button) dialog.getDialogPane().lookupButton(approve);
        approveButton.getStyleClass().add("primary-button");
        approveButton.setDefaultButton(false);
        Button rejectButton = (Button) dialog.getDialogPane().lookupButton(reject);
        rejectButton.getStyleClass().add("secondary-button");
        ButtonType selected = dialog.showAndWait().orElse(ButtonType.CANCEL);
        OrderStatus choice = null;
        if (selected == approve)
        {
            choice = OrderStatus.APPROVED;
        }
        else if (selected == reject)
        {
            choice = OrderStatus.REJECTED;
        }
        return choice;
    }

    private VBox createContent(Order order, Label feedback)
    {
        Label identity = new Label("Orden: " + order.getId().getValue());
        identity.setWrapText(true);
        Label beneficiary = new Label("Beneficiario: " + order.getBeneficiary().getValue());
        beneficiary.setWrapText(true);
        Label amount = new Label("Monto (MXN): " + BigDecimal.valueOf(order.getAmount().getCents(), CENTS_SCALE).toPlainString());
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern(DATE_FORMAT).withZone(ZoneId.systemDefault());
        Label date = new Label("Fecha: " + formatter.format(Instant.ofEpochMilli(order.getCreatedAtMs())));
        TextArea description = new TextArea(order.getDescription().getValue());
        description.setWrapText(true);
        description.setEditable(false);
        description.setPrefRowCount(DESCRIPTION_ROWS);
        Label warning = new Label("Revisa el documento antes de decidir. Si lo guardas, quedará una copia fuera de SecureVault.");
        warning.setWrapText(true);
        warning.getStyleClass().add("muted-text");
        VBox content = new VBox(SPACING, identity, new Label("Operador: " + order.getOperatorId()), beneficiary,
            amount, date, new Label("Descripción"), description, warning, feedback);
        return content;
    }

    private void saveDocument(Window owner, OrderSubmission submission, Label feedback)
    {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Guardar documento de respaldo");
        chooser.setInitialFileName("respaldo-" + submission.getOrder().getId().getValue() + PDF_EXTENSION);
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("Documento PDF", "*.pdf", "*.PDF"));
        File target = chooser.showSaveDialog(owner);
        if (target != null)
        {
            if (target.getName().toLowerCase(Locale.ROOT).endsWith(PDF_EXTENSION))
            {
                try
                {
                    Files.write(target.toPath(), submission.getDocument(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                    feedback.setText("Documento guardado. Protégelo y elimina la copia cuando ya no la necesites.");
                }
                catch (IOException exception)
                {
                    LOGGER.warning("No se pudo guardar completamente el documento de respaldo.");
                    feedback.setText("No se pudo guardar el documento. Elige un archivo nuevo y comprueba la ubicación.");
                }
                catch (SecurityException exception)
                {
                    LOGGER.warning("No se permitió guardar el documento de respaldo.");
                    feedback.setText("No se permitió guardar el documento en esa ubicación.");
                }
            }
            else
            {
                feedback.setText("Selecciona un nombre con extensión PDF.");
            }
        }
    }
}
