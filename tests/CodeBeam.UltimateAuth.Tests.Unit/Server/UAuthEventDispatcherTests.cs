using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class UAuthEventDispatcherTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Catch_all_runs_before_the_matching_callback(bool logout)
    {
        var data = new TestData();
        var calls = new List<string>();
        var dispatcher = CreateOptionsDispatcher(new UAuthEvents
        {
            OnAnyEvent = _ => Record("any"),
            OnUserLoggedIn = _ => Record("login"),
            OnUserLoggedOut = _ => Record("logout")
        });

        IAuthEventContext context = logout
            ? new UserLoggedOutContext(new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow), data.Ids.DefaultTenant, data.Ids.DefaultUser, UAuthMode.PureOpaque)
            : Login(data);
        await dispatcher.DispatchAsync(context);

        Assert.Equal(new[] { "any", logout ? "logout" : "login" }, calls);

        Task Record(string name)
        {
            calls.Add(name);
            return Task.CompletedTask;
        }
    }

    [Theory]
    [InlineData("synchronous")]
    [InlineData("faulted task")]
    [InlineData("canceled task")]
    public async Task Catch_all_failure_does_not_prevent_the_dedicated_callback(string failure)
    {
        var observed = new List<UserLoggedInContext>();
        var context = Login(new TestData());
        var dispatcher = CreateOptionsDispatcher(new UAuthEvents
        {
            OnAnyEvent = _ => failure switch
            {
                "synchronous" => throw new InvalidOperationException(),
                "faulted task" => Task.FromException(new InvalidOperationException()),
                _ => Task.FromCanceled(new CancellationToken(canceled: true))
            },
            OnUserLoggedIn = publication =>
            {
                observed.Add(publication);
                return Task.CompletedTask;
            }
        });

        await dispatcher.DispatchAsync(context);

        Assert.Same(context, Assert.Single(observed));
    }

    [Fact]
    public async Task Dispatch_completes_without_callbacks()
    {
        await CreateOptionsDispatcher(new UAuthEvents()).DispatchAsync(Login(new TestData()));
    }

    [Fact]
    public async Task Multicast_awaits_each_entry_before_starting_the_next()
    {
        var first = new AsyncOperationGate("first multicast callback", TimeSpan.FromSeconds(10));
        var last = new AsyncOperationGate("last multicast callback", TimeSpan.FromSeconds(10));
        var ct = TestContext.Current.CancellationToken;
        var lastStarted = false;
        Func<IAuthEventContext, Task> callbacks = _ => first.ReachAsync(ct);
        callbacks += _ =>
        {
            lastStarted = true;
            return last.ReachAsync(ct);
        };

        var dispatch = CreateOptionsDispatcher(new UAuthEvents { OnAnyEvent = callbacks })
            .DispatchAsync(Login(new TestData()));

        try
        {
            await first.WaitUntilReachedAsync(ct);
            Assert.False(lastStarted);
            Assert.False(dispatch.IsCompleted);
            first.Release();

            await last.WaitUntilReachedAsync(ct);
            Assert.True(lastStarted);
            Assert.False(dispatch.IsCompleted);
        }
        finally
        {
            first.Release();
            last.Release();
            await dispatch;
        }
    }

    [Fact]
    public async Task Multicast_continues_after_a_synchronous_throw()
    {
        var calls = new List<string>();
        Func<IAuthEventContext, Task> callbacks = _ => throw new InvalidOperationException();
        callbacks += _ =>
        {
            calls.Add("later multicast entry");
            return Task.CompletedTask;
        };
        var dispatcher = CreateOptionsDispatcher(new UAuthEvents
        {
            OnAnyEvent = callbacks,
            OnUserLoggedIn = _ =>
            {
                calls.Add("dedicated");
                return Task.CompletedTask;
            }
        });

        await dispatcher.DispatchAsync(Login(new TestData()));

        Assert.Equal(new[] { "later multicast entry", "dedicated" }, calls);
    }

    internal static UAuthEventDispatcher CreateOptionsDispatcher(UAuthEvents options)
        => new(new UAuthEventSubscriptions(options, []), Mock.Of<IServiceProvider>(), NullLogger<UAuthEventDispatcher>.Instance);

    private static UserLoggedInContext Login(TestData data)
        => new(new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow), data.Ids.DefaultTenant, data.Ids.DefaultUser, UAuthMode.PureOpaque);
}
