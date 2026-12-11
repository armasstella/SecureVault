package mx.uv.securevault.client.presentation;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import mx.uv.securevault.client.service.AuditReport;
import mx.uv.securevault.contracts.protocol.AuditProtocol;
import mx.uv.securevault.contracts.protocol.AuditProtocol.Verification;
import mx.uv.securevault.domain.order.OrderStatus;
import mx.uv.securevault.contracts.protocol.ResultCode;

public final class AuditWorkspaceController
{
    private static final String ERROR_STYLE = "feedback-error";
    private static final DateTimeFormatter DATE_FORMAT = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
        .withZone(ZoneId.systemDefault());
    private ViewNavigator navigator;
    private AuditProtocol.Chain chain;
    @FXML private TableView<AuditProtocol.Row> ordersTable;
    @FXML private TableColumn<AuditProtocol.Row, String> orderIdColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> orderDateColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> orderStatusColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> orderIntegrityColumn;
    @FXML private TableView<AuditProtocol.Row> eventsTable;
    @FXML private TableColumn<AuditProtocol.Row, String> eventIdColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> eventDateColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> eventCodeColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> eventResultColumn;
    @FXML private TableColumn<AuditProtocol.Row, String> eventIntegrityColumn;
    @FXML private Label auditSummaryLabel;

    public void configure(ViewNavigator navigator)
    {
        this.navigator = navigator;
        orderIdColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatOrderId(cell.getValue().getIdentifier())));
        orderDateColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatDate(cell.getValue().getTimestamp())));
        orderStatusColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatStatus(cell.getValue().getCategory())));
        orderIntegrityColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatIntegrity(cell.getValue().getOutcome())));
        eventIdColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(cell.getValue().getIdentifier()));
        eventDateColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatDate(cell.getValue().getTimestamp())));
        eventCodeColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(cell.getValue().getCategory()));
        eventResultColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatStatus(cell.getValue().getOutcome())));
        eventIntegrityColumn.setCellValueFactory(cell -> new ReadOnlyStringWrapper(formatEventIntegrity(cell.getValue())));
    }

    @FXML
    private void handleRefresh()
    {
        requestAudit(false);
    }

    @FXML
    private void handleVerify()
    {
        requestAudit(true);
    }

    private void requestAudit(boolean verify)
    {
        chain = null;
        ordersTable.getItems().clear();
        eventsTable.getItems().clear();
        auditSummaryLabel.getStyleClass().remove(ERROR_STYLE);
        auditSummaryLabel.setText("Consultando registros…");
        if (verify)
        {
            auditSummaryLabel.setText("Ejecutando auditoría…");
        }
        navigator.audit(verify, status -> finishAudit(status, verify));
    }

    private void finishAudit(ResultCode status, boolean verify)
    {
        if (status == ResultCode.INVALID_TOKEN)
        {
            navigator.showLogin("La sesión terminó. Inicia sesión nuevamente.");
        }
        else
        {
            AuditReport report = navigator.getAuditReport();
            chain = report.getChain();
            ordersTable.getItems().setAll(report.getOrders().getRows());
            eventsTable.getItems().setAll(report.getEvents().getRows());
            showSummary(report, status, verify);
        }
    }

    private void showSummary(AuditReport report, ResultCode status, boolean verify)
    {
        StringBuilder summary = new StringBuilder();
        List<AuditProtocol.Row> orders = report.getOrders().getRows();
        int invalidOrders = countOrders(orders, Verification.INVALID);
        int orderErrors = countOrders(orders, Verification.ERROR);
        if (verify)
        {
            orderErrors += countOrders(orders, Verification.NOT_VERIFIED);
        }
        boolean incomplete = status != ResultCode.SUCCESS || !report.getOrders().isComplete()
            || !report.getEvents().isComplete() || orderErrors > 0;
        summary.append("Órdenes consultadas: ").append(orders.size())
            .append(". Eventos consultados: ").append(report.getEvents().getRows().size()).append('.');
        if (verify)
        {
            summary.append("\nÓrdenes íntegras: ").append(countOrders(orders, Verification.VALID))
                .append(". Con inconsistencias: ").append(invalidOrders)
                .append(". No verificables: ").append(orderErrors).append('.');
            appendChainSummary(summary);
            summary.append("\nLa consulta de órdenes, la lista de eventos y la verificación de la cadena corresponden a momentos distintos.");
        }
        if (status == ResultCode.INTEGRITY_REJECTED)
        {
            summary.append("\nSe encontró un registro con un formato inconsistente.");
        }
        if (incomplete)
        {
            summary.append("\nEl resultado está incompleto. No se pudo confirmar la integridad de todos los registros.");
        }
        auditSummaryLabel.setText(summary.toString());
        if (incomplete || invalidOrders > 0 || (verify && (chain == null || !chain.isValid())))
        {
            auditSummaryLabel.getStyleClass().add(ERROR_STYLE);
        }
    }

    private void appendChainSummary(StringBuilder summary)
    {
        if (chain == null)
        {
            summary.append("\nBitácora: no fue posible verificar la cadena.");
        }
        else if (chain.isValid())
        {
            summary.append("\nCadena de la bitácora íntegra al verificarla. Registros verificados: ")
                .append(chain.getVerifiedRecords()).append('.');
        }
        else
        {
            summary.append("\nSe detectó una inconsistencia en la cadena de la bitácora. Registros verificados antes del fallo: ")
                .append(chain.getVerifiedRecords()).append('.');
            if (chain.getFirstInvalidId() > 0)
            {
                summary.append(" Primera inconsistencia en el registro ")
                    .append(chain.getFirstInvalidId()).append('.');
            }
            else
            {
                summary.append(" El cierre de la cadena no coincide con lo registrado.");
            }
        }
    }

    private int countOrders(List<AuditProtocol.Row> orders, Verification outcome)
    {
        int count = 0;
        for (AuditProtocol.Row order : orders)
        {
            if (outcome.name().equals(order.getOutcome()))
            {
                count++;
            }
        }
        return count;
    }

    private String formatEventIntegrity(AuditProtocol.Row row)
    {
        String integrity = "Sin verificar";
        if (chain != null)
        {
            long id = Long.parseLong(row.getIdentifier());
            if (id <= chain.getVerifiedRecords())
            {
                integrity = "ID en el tramo verificado";
            }
            else
            {
                integrity = "No certificado";
                if (!chain.isValid() && id == chain.getFirstInvalidId())
                {
                    integrity = "Inconsistencia";
                }
            }
        }
        return integrity;
    }

    private String formatIntegrity(String outcome)
    {
        String label = "Sin verificar";
        if (Verification.VALID.name().equals(outcome))
        {
            label = "Íntegra";
        }
        else if (Verification.INVALID.name().equals(outcome))
        {
            label = "Inconsistencia";
        }
        else if (Verification.ERROR.name().equals(outcome))
        {
            label = "No verificable";
        }
        return label;
    }

    private String formatStatus(String status)
    {
        String label = "Desconocido";
        if (OrderStatus.PENDING.name().equals(status))
        {
            label = "Pendiente";
        }
        else if (OrderStatus.APPROVED.name().equals(status))
        {
            label = "Aprobada";
        }
        else if (OrderStatus.REJECTED.name().equals(status))
        {
            label = "Rechazado";
        }
        else if (ResultCode.SUCCESS.name().equals(status))
        {
            label = "Correcto";
        }
        else if (Verification.ERROR.name().equals(status))
        {
            label = "Error";
        }
        return label;
    }

    private String formatDate(long timestamp)
    {
        String date = "No disponible";
        if (timestamp > 0)
        {
            date = DATE_FORMAT.format(Instant.ofEpochMilli(timestamp));
        }
        return date;
    }

    private String formatOrderId(String identifier)
    {
        String id = identifier.substring(0, 8) + "-" + identifier.substring(8, 12) + "-"
            + identifier.substring(12, 16) + "-" + identifier.substring(16, 20) + "-" + identifier.substring(20);
        return id;
    }
}
