using Behrouzan.Auth.Authentication;
using Behrouzan.Auth.EntityFrameworkCore.Authentication;
using Behrouzan.Auth.EntityFrameworkCore.Extensions;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Behrouzan.Auth.EntityFrameworkCore.Tests.Authentication;

public sealed class PostgreSqlRefreshTokenStoreTests
{
    private const string VariableName = "BEHROUZAN_AUTH_POSTGRES_TEST_CONNECTION";
    private const string ExpectedDatabase = "behrouzan_auth_refresh_tokens_test";
    private static readonly DateTimeOffset Now = new(2026, 9, 20, 12, 0, 0, TimeSpan.Zero);

    [PostgreSqlFact]
    public async Task PersistsTokenAndExpiration()
    {
        await using var fixture = await Fixture.CreateAsync();
        var user = await fixture.AddUserAsync();
        var token = Token(user, Now.AddDays(1));
        await fixture.Store.InsertAsync(token);

        var found = await fixture.Store.FindByHashAsync(token.TokenHash);
        Assert.NotNull(found);
        Assert.Equal(token.TokenId, found.TokenId);
        Assert.Equal(user, found.UserId);
        Assert.Equal(token.ExpiresAt, found.ExpiresAt);
        Assert.Null(found.RevokedAt);
    }

    [PostgreSqlFact]
    public async Task RotatesAndPersistsReplacement()
    {
        await using var fixture = await Fixture.CreateAsync();
        var user = await fixture.AddUserAsync();
        var current = Token(user, Now.AddDays(1));
        var replacement = Token(user, Now.AddDays(2));
        await fixture.Store.InsertAsync(current);

        var result = await fixture.Store.SaveRotationAsync(Rotation(current, Now), replacement);
        var old = await fixture.Store.FindByHashAsync(current.TokenHash);
        var next = await fixture.Store.FindByHashAsync(replacement.TokenHash);
        Assert.True(result.Succeeded);
        Assert.Equal(Now, old!.RevokedAt);
        Assert.Equal(RefreshTokenRevocationReason.Rotated, old.RevocationReason);
        Assert.Equal(replacement.TokenId, old.ReplacedByTokenId);
        Assert.Equal(replacement.TokenId, next!.TokenId);
        Assert.Null(next.RevokedAt);
    }

    [PostgreSqlFact]
    public async Task ExpiredRotationRollsBackReplacement()
    {
        await using var fixture = await Fixture.CreateAsync();
        var user = await fixture.AddUserAsync();
        var current = Token(user, Now);
        var replacement = Token(user, Now.AddDays(1));
        await fixture.Store.InsertAsync(current);

        var result = await fixture.Store.SaveRotationAsync(Rotation(current, Now), replacement);
        Assert.False(result.Succeeded);
        Assert.Equal(Now, result.ExpiresAt);
        Assert.Null((await fixture.Store.FindByHashAsync(current.TokenHash))!.RevokedAt);
        Assert.Null(await fixture.Store.FindByHashAsync(replacement.TokenHash));
    }

    [PostgreSqlFact]
    public async Task ReuseRollsBackSecondReplacement()
    {
        await using var fixture = await Fixture.CreateAsync();
        var user = await fixture.AddUserAsync();
        var current = Token(user, Now.AddDays(1));
        var first = Token(user, Now.AddDays(2));
        var second = Token(user, Now.AddDays(2));
        await fixture.Store.InsertAsync(current);

        Assert.True((await fixture.Store.SaveRotationAsync(Rotation(current, Now), first)).Succeeded);
        var reused = await fixture.Store.SaveRotationAsync(Rotation(current, Now.AddMinutes(1)), second);
        Assert.False(reused.Succeeded);
        Assert.Equal(RefreshTokenRevocationReason.Rotated, reused.RevocationReason);
        Assert.Equal(first.TokenId, reused.ReplacedByTokenId);
        Assert.NotNull(await fixture.Store.FindByHashAsync(first.TokenHash));
        Assert.Null(await fixture.Store.FindByHashAsync(second.TokenHash));
    }

    [PostgreSqlFact]
    public async Task SingleAndUserWideRevocationRespectScopeAndExpiration()
    {
        await using var fixture = await Fixture.CreateAsync();
        var user = await fixture.AddUserAsync();
        var otherUser = await fixture.AddUserAsync();
        var single = Token(user, Now.AddDays(1));
        var active = Token(user, Now.AddDays(2));
        var expired = Token(user, Now);
        var other = Token(otherUser, Now.AddDays(1));
        foreach (var token in new[] { single, active, expired, other })
            await fixture.Store.InsertAsync(token);

        await fixture.Store.SaveRevocationAsync(new RefreshTokenRevocationData
        {
            TokenId = single.TokenId,
            RevokedAt = Now,
            RevocationReason = RefreshTokenRevocationReason.Logout
        });
        await fixture.Store.RevokeAllAsync(user, Now, RefreshTokenRevocationReason.LogoutAll);

        var singleResult = await fixture.Store.FindByHashAsync(single.TokenHash);
        var activeResult = await fixture.Store.FindByHashAsync(active.TokenHash);
        Assert.Equal(RefreshTokenRevocationReason.Logout, singleResult!.RevocationReason);
        Assert.Equal(Now, singleResult.RevokedAt);
        Assert.Equal(RefreshTokenRevocationReason.LogoutAll, activeResult!.RevocationReason);
        Assert.Equal(Now, activeResult.RevokedAt);
        Assert.Null((await fixture.Store.FindByHashAsync(expired.TokenHash))!.RevokedAt);
        Assert.Null((await fixture.Store.FindByHashAsync(other.TokenHash))!.RevokedAt);
    }

    [PostgreSqlFact]
    public async Task ConcurrentRotationsPersistExactlyOneReplacement()
    {
        await using var fixture = await Fixture.CreateAsync();
        var user = await fixture.AddUserAsync();
        var current = Token(user, Now.AddDays(1));
        var first = Token(user, Now.AddDays(2));
        var second = Token(user, Now.AddDays(2));
        await fixture.Store.InsertAsync(current);

        await using var firstContext = fixture.NewContext();
        await using var secondContext = fixture.NewContext();
        var results = await Task.WhenAll(
            new RefreshTokenStore<TestDbContext, Guid>(firstContext)
                .SaveRotationAsync(Rotation(current, Now), first),
            new RefreshTokenStore<TestDbContext, Guid>(secondContext)
                .SaveRotationAsync(Rotation(current, Now), second));

        var old = await fixture.Store.FindByHashAsync(current.TokenHash);
        var firstPersisted = await fixture.Store.FindByHashAsync(first.TokenHash);
        var secondPersisted = await fixture.Store.FindByHashAsync(second.TokenHash);
        Assert.Equal(1, results.Count(result => result.Succeeded));
        Assert.Equal(1, (firstPersisted is null ? 0 : 1) + (secondPersisted is null ? 0 : 1));
        var winner = firstPersisted ?? secondPersisted;
        var loser = results.Single(result => !result.Succeeded);
        Assert.Equal(Now, old!.RevokedAt);
        Assert.Equal(RefreshTokenRevocationReason.Rotated, old.RevocationReason);
        Assert.Equal(winner!.TokenId, old.ReplacedByTokenId);
        Assert.Equal(Now, loser.RevokedAt);
        Assert.Equal(RefreshTokenRevocationReason.Rotated, loser.RevocationReason);
        Assert.Equal(winner.TokenId, loser.ReplacedByTokenId);
    }

    private static RefreshTokenCreateData<Guid> Token(Guid user, DateTimeOffset expiresAt) => new()
    {
        TokenId = Guid.NewGuid(), UserId = user,
        TokenHash = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32),
        CreatedAt = Now.AddDays(-1), ExpiresAt = expiresAt
    };

    private static RefreshTokenRotationData Rotation(RefreshTokenCreateData<Guid> token, DateTimeOffset at) => new()
    {
        TokenId = token.TokenId, RevokedAt = at,
        RevocationReason = RefreshTokenRevocationReason.Rotated
    };

    private sealed class PostgreSqlFactAttribute : FactAttribute
    {
        public PostgreSqlFactAttribute()
        {
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(VariableName)))
                Skip = $"Set {VariableName} to run PostgreSQL integration tests.";
        }
    }

    private sealed class TestUser : IdentityUser<Guid>;
    private sealed class TestRole : IdentityRole<Guid>;

    private sealed class TestDbContext(DbContextOptions<TestDbContext> options)
        : IdentityDbContext<TestUser, TestRole, Guid>(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            builder.ConfigureBehrouzanAuth<TestUser, TestRole, Guid>();
        }
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private readonly DbContextOptions<TestDbContext> _options;
        private readonly List<Guid> _users = [];
        public TestDbContext Context { get; }
        public RefreshTokenStore<TestDbContext, Guid> Store { get; }

        private Fixture(DbContextOptions<TestDbContext> options)
        {
            _options = options;
            Context = NewContext();
            Store = new RefreshTokenStore<TestDbContext, Guid>(Context);
        }

        public static async Task<Fixture> CreateAsync()
        {
            var raw = Environment.GetEnvironmentVariable(VariableName);
            if (string.IsNullOrWhiteSpace(raw))
                throw new InvalidOperationException($"{VariableName} is required.");

            NpgsqlConnectionStringBuilder connection;
            try { connection = new NpgsqlConnectionStringBuilder(raw); }
            catch (ArgumentException) { throw new InvalidOperationException($"{VariableName} is invalid."); }
            if (!string.Equals(connection.Database, ExpectedDatabase, StringComparison.Ordinal))
                throw new InvalidOperationException($"PostgreSQL tests require database {ExpectedDatabase}.");
            if (connection.Host is not ("localhost" or "127.0.0.1" or "::1"))
                throw new InvalidOperationException("PostgreSQL tests require a local host.");

            var options = new DbContextOptionsBuilder<TestDbContext>()
                .UseNpgsql(connection.ConnectionString)
                .EnableSensitiveDataLogging(false)
                .Options;
            var fixture = new Fixture(options);
            try
            {
                await fixture.Context.Database.EnsureCreatedAsync();
                return fixture;
            }
            catch
            {
                await fixture.Context.DisposeAsync();
                throw;
            }
        }

        public TestDbContext NewContext() => new(_options);

        public async Task<Guid> AddUserAsync()
        {
            var user = new TestUser { Id = Guid.NewGuid(), UserName = Guid.NewGuid().ToString() };
            Context.Users.Add(user);
            await Context.SaveChangesAsync();
            _users.Add(user.Id);
            return user.Id;
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                Context.ChangeTracker.Clear();
                if (_users.Count != 0)
                {
                    await Context.Set<RefreshToken<Guid>>()
                        .Where(token => _users.Contains(token.UserId))
                        .ExecuteUpdateAsync(setters => setters
                            .SetProperty(token => token.ReplacedByTokenId, (Guid?)null));
                    await Context.Set<RefreshToken<Guid>>()
                        .Where(token => _users.Contains(token.UserId))
                        .ExecuteDeleteAsync();
                    await Context.Users.Where(user => _users.Contains(user.Id)).ExecuteDeleteAsync();
                }
            }
            finally
            {
                await Context.DisposeAsync();
            }
        }
    }
}
