# PostgreSQL refresh-token integration tests

These six tests are opt-in and exercise the existing EF Core refresh-token store against PostgreSQL. They do not use Docker or change the application database. Without `BEHROUZAN_AUTH_POSTGRES_TEST_CONNECTION`, they appear as skipped while the rest of the solution runs normally.

Create an **empty, dedicated** local database named exactly `behrouzan_auth_refresh_tokens_test` and a dedicated login outside this test suite. The tests reject any other database name or a non-local host before opening a connection. The login needs `CONNECT` on that database and `USAGE` and `CREATE` on its schema for EF Core `EnsureCreated`. It also needs permission to select, insert, update, and delete rows in the tables it creates. It needs no access to other databases, no `CREATEDB` privilege, and no migration privileges outside the dedicated test database.

Supply host, port, database name, login, and authentication through the `BEHROUZAN_AUTH_POSTGRES_TEST_CONNECTION` environment variable in your local shell or another private process environment. Do not put credentials in source, committed settings, shell history, or test logs. Never print the variable's value. The tests create the schema in the dedicated database on the first run and remove their own user and token rows after each case; they do not drop the database.

Run only the focused tests:

```powershell
dotnet test tests/Behrouzan.Auth.EntityFrameworkCore.Tests/Behrouzan.Auth.EntityFrameworkCore.Tests.csproj --filter FullyQualifiedName~PostgreSqlRefreshTokenStoreTests
```

Use an empty database because `EnsureCreated` does not add missing tables when other tables already exist. Setup closes its context if schema creation fails; it does not drop or undo a partially created schema. After each test, cleanup removes only users created by that test and their tokens, including when an assertion fails. If cleanup itself fails, rows may remain in the dedicated database and require manual inspection there.

The concurrent rotation case starts competing calls from two independent EF contexts and checks the committed token rows. `Task.WhenAll` does not guarantee that the transactions overlap at the conditional update. A provider locking error or an outcome other than one successful rotation and one controlled loser fails the test for investigation.
