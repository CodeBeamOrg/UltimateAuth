using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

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
        var dispatcher = new UAuthEventDispatcher(new UAuthEvents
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
        var dispatcher = new UAuthEventDispatcher(new UAuthEvents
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
        await new UAuthEventDispatcher(new UAuthEvents()).DispatchAsync(Login(new TestData()));
    }

    [Fact]
    public async Task Current_multicast_slot_awaits_only_the_last_task()
    {
        var first = new AsyncOperationGate("first multicast callback", TimeSpan.FromSeconds(10));
        var last = new AsyncOperationGate("last multicast callback", TimeSpan.FromSeconds(10));
        var ct = TestContext.Current.CancellationToken;
        Task? firstTask = null;
        Func<IAuthEventContext, Task> callbacks = _ => firstTask = first.ReachAsync(ct);
        callbacks += _ => last.ReachAsync(ct);

        var dispatch = new UAuthEventDispatcher(new UAuthEvents { OnAnyEvent = callbacks })
            .DispatchAsync(Login(new TestData()));

        try
        {
            await first.WaitUntilReachedAsync(ct);
            await last.WaitUntilReachedAsync(ct);
            Assert.False(dispatch.IsCompleted);

            last.Release();
            await dispatch.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Assert.NotNull(firstTask);
            Assert.False(firstTask.IsCompleted);
        }
        finally
        {
            first.Release();
            last.Release();
            if (firstTask is not null)
                await firstTask;
            await dispatch;
        }
    }

    [Fact]
    public async Task Current_multicast_slot_stops_after_a_synchronous_throw()
    {
        var calls = new List<string>();
        Func<IAuthEventContext, Task> callbacks = _ => throw new InvalidOperationException();
        callbacks += _ =>
        {
            calls.Add("later multicast entry");
            return Task.CompletedTask;
        };
        var dispatcher = new UAuthEventDispatcher(new UAuthEvents
        {
            OnAnyEvent = callbacks,
            OnUserLoggedIn = _ =>
            {
                calls.Add("dedicated");
                return Task.CompletedTask;
            }
        });

        await dispatcher.DispatchAsync(Login(new TestData()));

        Assert.Equal(new[] { "dedicated" }, calls);
    }

    private static UserLoggedInContext Login(TestData data)
        => new(new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow), data.Ids.DefaultTenant, data.Ids.DefaultUser, UAuthMode.PureOpaque);
}
