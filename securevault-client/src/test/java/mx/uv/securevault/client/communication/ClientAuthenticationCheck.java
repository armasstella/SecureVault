package mx.uv.securevault.client.communication;

import java.io.Console;
import java.io.IOError;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.logging.Logger;
import javax.net.ssl.SSLContext;
import mx.uv.securevault.contracts.protocol.AuthenticationProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;
import mx.uv.securevault.domain.authentication.Role;
import mx.uv.securevault.domain.primitives.ReadOnceSecret;
import mx.uv.securevault.security.configuration.ConsoleKeyStoreReader;
import mx.uv.securevault.security.exceptions.CryptographyException;

public final class ClientAuthenticationCheck
{
    private static final int PROXY_PORT = 5506;
    private static final String HYBRID_ALIAS = "proxy-hybrid";
    private static final String INVALID_TOKEN = "header.payload.signature";
    private static final Logger LOGGER = Logger.getLogger(ClientAuthenticationCheck.class.getName());
    private final Console console;
    private final SecureClient client;

    private ClientAuthenticationCheck(Console console, SecureClient client)
    {
        this.console = console;
        this.client = client;
    }

    public static void main(String[] args)
    {
        boolean success = false;
        Console console = System.console();
        if (args.length == 2 && console != null)
        {
            try
            {
                ConsoleKeyStoreReader reader = new ConsoleKeyStoreReader(console);
                SSLContext context = reader.readClientContext(Paths.get(args[0]));
                PublicKey key = reader.readPublicKey(Paths.get(args[1]), HYBRID_ALIAS);
                SecureClient client = new SecureClient(context, key, new InetSocketAddress("localhost", PROXY_PORT));
                ClientAuthenticationCheck test = new ClientAuthenticationCheck(console, client);
                success = test.run();
            }
            catch (CryptographyException exception)
            {
                LOGGER.severe("No fue posible preparar la comunicación del cliente de prueba.");
            }
            catch (InvalidPathException exception)
            {
                LOGGER.severe("Una ruta de almacén del cliente no es válida.");
            }
            catch (IOError exception)
            {
                LOGGER.severe("No fue posible leer las credenciales desde la consola.");
            }
        }
        else
        {
            LOGGER.severe("Ejecuta desde una terminal con los almacenes de confianza TLS y de cifrado híbrido.");
        }
        if (!success)
        {
            System.exit(1);
        }
    }

    private boolean run()
    {
        boolean success = false;
        String username = console.readLine("Usuario de SecureVault (operator, authorizer, auditor): ");
        Role role = expectedRole(username);
        if (role != null)
        {
            boolean pingVerified = check(client.exchange(RequestType.PING, new byte[0]),
                ResultCode.SUCCESS, "comunicación PING verificada a través del proxy");
            boolean invalidTokenRejected = check(client.protectedRequest(RequestType.SESSION_STATUS,
                INVALID_TOKEN, new byte[0]), ResultCode.INVALID_TOKEN, "token inválido rechazado");
            boolean passwordRejected = check(client.login(username, new ReadOnceSecret(new char[] {'x'})),
                ResultCode.AUTHENTICATION_FAILED, "contraseña incorrecta rechazada");
            if (pingVerified && invalidTokenRejected && passwordRejected)
            {
                String token = authenticate(username);
                if (token != null)
                {
                    success = verifySession(token, role);
                }
            }
        }
        else
        {
            System.err.println("FAIL: selecciona uno de los tres usuarios del laboratorio.");
        }
        return success;
    }

    private String authenticate(String username)
    {
        String token = null;
        char[] password = console.readPassword("Contraseña de SecureVault: ");
        ProtocolMessage<ResultCode> reply = client.login(username, new ReadOnceSecret(password));
        byte[] challenge = null;
        if (reply != null)
        {
            if (reply.getCode() == ResultCode.MFA_REQUIRED
                && reply.getPayload().length == AuthenticationProtocol.CHALLENGE_BYTES)
            {
                challenge = Arrays.copyOf(reply.getPayload(), reply.getPayload().length);
                System.out.println("PASS: contraseña válida; se requiere MFA antes de emitir el JWT.");
            }
            else
            {
                System.err.println("FAIL: inicio de sesión: " + reply.getCode());
            }
            reply.clearPayload();
        }
        else
        {
            System.err.println("FAIL: no se recibió respuesta al inicio de sesión.");
        }
        if (challenge != null)
        {
            char[] code = console.readPassword("Código MFA vigente: ");
            token = verifyChallenge(challenge, new ReadOnceSecret(code));
            Arrays.fill(challenge, (byte) 0);
        }
        return token;
    }

    private String verifyChallenge(byte[] challenge, ReadOnceSecret code)
    {
        String token = null;
        ProtocolMessage<ResultCode> reply = client.verifyMfa(challenge, code);
        if (reply != null)
        {
            if (reply.getCode() == ResultCode.SUCCESS && reply.getPayload().length > 0)
            {
                token = new String(reply.getPayload(), StandardCharsets.US_ASCII);
                System.out.println("PASS: MFA válido; JWT recibido a través del proxy.");
            }
            else
            {
                System.err.println("FAIL: verificación MFA: " + reply.getCode());
            }
            reply.clearPayload();
        }
        else
        {
            System.err.println("FAIL: no se recibió respuesta a la verificación MFA.");
        }
        if (token != null)
        {
            char[] dummyCode = new char[] {'0', '0', '0', '0', '0', '0'};
            boolean rejected = check(client.verifyMfa(challenge, new ReadOnceSecret(dummyCode)),
                ResultCode.AUTHENTICATION_FAILED, "desafío MFA consumido rechazado");
            if (!rejected)
            {
                check(client.protectedRequest(RequestType.LOGOUT, token, new byte[0]),
                    ResultCode.SUCCESS, "cierre de sesión de prueba");
                token = null;
            }
        }
        return token;
    }

    private boolean verifySession(String token, Role role)
    {
        boolean valid = checkRole(token, role);
        RequestType allowed = allowedRequest(role);
        RequestType forbidden = forbiddenRequest(role);
        boolean permitted = check(client.protectedRequest(allowed, token, new byte[0]),
            ResultCode.NOT_IMPLEMENTED, "rol autorizado; operación de negocio aún no implementada");
        boolean denied = check(client.protectedRequest(forbidden, token, new byte[0]),
            ResultCode.FORBIDDEN, "operación de otro rol rechazada por el servidor");
        boolean loggedOut = check(client.protectedRequest(RequestType.LOGOUT, token, new byte[0]),
            ResultCode.SUCCESS, "cierre de sesión y revocación persistente");
        boolean revoked = check(client.protectedRequest(RequestType.SESSION_STATUS, token, new byte[0]),
            ResultCode.INVALID_TOKEN, "token revocado rechazado");
        boolean success = valid && permitted && denied && loggedOut && revoked;
        return success;
    }

    private boolean checkRole(String token, Role role)
    {
        boolean valid = false;
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.SESSION_STATUS, token, new byte[0]);
        if (reply != null)
        {
            valid = reply.getCode() == ResultCode.SUCCESS
                && role.name().equals(new String(reply.getPayload(), StandardCharsets.US_ASCII));
            reply.clearPayload();
        }
        if (valid)
        {
            System.out.println("PASS: sesión válida y rol confirmado por el servidor: " + role);
        }
        else
        {
            System.err.println("FAIL: no se confirmó el rol de la sesión.");
        }
        return valid;
    }

    private boolean check(ProtocolMessage<ResultCode> reply, ResultCode expected, String description)
    {
        boolean success = false;
        if (reply != null)
        {
            success = reply.getCode() == expected && reply.getPayload().length == 0;
            if (!success)
            {
                System.err.println("Respuesta recibida: " + reply.getCode() + "; esperada: " + expected);
            }
            reply.clearPayload();
        }
        if (success)
        {
            System.out.println("PASS: " + description + ".");
        }
        else
        {
            System.err.println("FAIL: " + description + ".");
        }
        return success;
    }

    private Role expectedRole(String username)
    {
        Role role = null;
        if ("operator".equals(username))
        {
            role = Role.OPERATOR;
        }
        else if ("authorizer".equals(username))
        {
            role = Role.AUTHORIZER;
        }
        else if ("auditor".equals(username))
        {
            role = Role.AUDITOR;
        }
        return role;
    }

    private RequestType allowedRequest(Role role)
    {
        RequestType type = RequestType.REGISTER_ORDER;
        if (role == Role.AUTHORIZER)
        {
            type = RequestType.LIST_PENDING_ORDERS;
        }
        else if (role == Role.AUDITOR)
        {
            type = RequestType.LIST_AUDIT_RECORDS;
        }
        return type;
    }

    private RequestType forbiddenRequest(Role role)
    {
        RequestType type = RequestType.REGISTER_ORDER;
        if (role == Role.OPERATOR)
        {
            type = RequestType.DECIDE_ORDER;
        }
        return type;
    }
}
