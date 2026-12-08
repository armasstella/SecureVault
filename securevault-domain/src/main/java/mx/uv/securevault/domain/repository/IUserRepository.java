package mx.uv.securevault.domain.repository;

import mx.uv.securevault.domain.authentication.UserCredentials;
import mx.uv.securevault.domain.exceptions.PersistenceException;
import mx.uv.securevault.domain.primitives.Username;

public interface IUserRepository
{
    UserCredentials findByUsername(Username username) throws PersistenceException;
}
