using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class UAuthEventSubscriptionTests
{
    [Fact]
    public async Task All_five_subscription_categories_share_the_context_and_run_in_order()
    {
        var state = new Observations();
        var options = new UAuthEvents
        {
            OnAnyEvent = context => state.Record("any", context),
            OnUserLoggedIn = context => state.Record("named", context)
        };
        options.On<UserLoggedInContext>(context => state.Record("generic 1", context));
        options.On<UserLoggedInContext>((context, ct) =>
        {
            state.ObserverToken = ct;
            return state.Record("generic 2", context);
        });
        options.On<UserLoggedOutContext>(context => state.Record("generic logout", context));

        await using var provider = Build(options, services =>
        {
            services.AddSingleton(state);
            services.AddScoped<ScopeDependency>();
            services.AddUAuthEventHandler<UserLoggedInContext, BothHandler>();
            services.AddUAuthEventHandler<UserLoggedInContext, BothHandler>();
            services.AddUAuthEventHandler<UserLoggedInContext, SecondHandler>();
            services.AddUAuthEventHandler<BothHandler>();
            services.AddUAuthEventHandler<BothHandler>();
            services.AddUAuthEventHandler<LastHandler>();
        });
        var context = Login();
        var scope = provider.CreateAsyncScope();
        try
        {
            var dispatcher = scope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>();
            var dependency = scope.ServiceProvider.GetRequiredService<ScopeDependency>();
            Assert.True(dispatcher.HasObservers<UserLoggedInContext>());
            Assert.True(dispatcher.HasObservers<UserLoggedOutContext>());
            await dispatcher.DispatchAsync(context);

            Assert.Equal(new[] { "any", "named", "generic 1", "generic 2", "typed", "second", "catch-all", "last" },
                state.Calls.Select(call => call.Name));
            Assert.All(state.Calls, call => Assert.Same(context, call.Context));
            Assert.All(state.Dependencies, instance => Assert.Same(dependency, instance));
            Assert.False(state.ObserverToken.CanBeCanceled);
            Assert.Equal(0, state.Disposed);

            await dispatcher.DispatchAsync(Logout());
            Assert.Equal(new[] { "any", "generic logout", "catch-all", "last" }, state.Calls.TakeLast(4).Select(call => call.Name));
        }
        finally
        {
            await scope.DisposeAsync();
        }

        Assert.Equal(2, state.Disposed);
    }

    [Fact]
    public async Task Activation_execution_and_diagnostic_failures_are_isolated()
    {
        var state = new Observations();
        var log = new ObserverLog();
        await using var provider = Build(new UAuthEvents(), services =>
        {
            services.AddSingleton(state);
            services.AddSingleton<ILogger<UAuthEventDispatcher>>(log);
            services.AddScoped<ScopeDependency>();
            services.AddUAuthEventHandler<UserLoggedInContext, FailingConstructor>();
            services.AddUAuthEventHandler<UserLoggedInContext, SecondHandler>();
            services.AddUAuthEventHandler<UserLoggedInContext, ThrowingHandler>();
            services.AddUAuthEventHandler<UserLoggedInContext, FailingTask>();
            services.AddUAuthEventHandler<UserLoggedInContext, CanceledHandler>();
            services.AddUAuthEventHandler<LastHandler>();
        });
        await using var scope = provider.CreateAsyncScope();

        var context = Login();
        await scope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>().DispatchAsync(context);
        Assert.Equal(new[] { "second", "last" }, state.Calls.Select(call => call.Name));
        Assert.Equal(4, log.Entries.Count);
        Assert.Contains("Activation", log.Entries[0]);
        Assert.All(log.Entries.Skip(1), entry => Assert.Contains("Invocation", entry));
        Assert.Contains("True", log.Entries[^1]);
        Assert.All(log.Entries, entry =>
        {
            Assert.DoesNotContain("private application data", entry);
            Assert.DoesNotContain(context.Metadata.EventId.ToString(), entry);
        });
    }

    [Fact]
    public async Task A_cloned_configuration_and_a_frozen_snapshot_do_not_share_registrations()
    {
        var calls = new List<string>();
        var options = new UAuthServerOptions();
        options.Events.On<UserLoggedInContext>(_ => Record("original"));
        var clone = options.Clone();
        clone.Events.On<UserLoggedInContext>(_ => Record("clone"));
        var dispatcher = UAuthEventDispatcherTests.CreateOptionsDispatcher(options.Events);
        var cloneDispatcher = UAuthEventDispatcherTests.CreateOptionsDispatcher(clone.Events);
        options.Events.On<UserLoggedInContext>(_ => Record("late"));

        Assert.True(dispatcher.HasObservers<UserLoggedInContext>());
        Assert.False(dispatcher.HasObservers<UserLoggedOutContext>());
        await dispatcher.DispatchAsync(Logout());
        await dispatcher.DispatchAsync(Login());
        await cloneDispatcher.DispatchAsync(Login());

        Assert.Equal(new[] { "original", "original", "clone" }, calls);

        Task Record(string name)
        {
            calls.Add(name);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Unrelated_typed_registrations_are_not_activated_and_direct_di_is_not_discovered()
    {
        var state = new Observations();
        await using var provider = Build(new UAuthEvents(), services =>
        {
            services.AddSingleton(state);
            services.AddScoped<ScopeDependency>();
            services.AddUAuthEventHandler<UserLoggedInContext, BothHandler>();
            services.AddScoped<IUAuthEventHandler, LastHandler>();
        });
        await using var scope = provider.CreateAsyncScope();
        var dispatcher = scope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>();
        Assert.False(dispatcher.HasObservers<UserLoggedOutContext>());
        Assert.True(dispatcher.HasObservers<UserLoggedInContext>());
        await dispatcher.DispatchAsync(Logout());
        Assert.Empty(state.Dependencies);
        Assert.Empty(state.Calls);
        await dispatcher.DispatchAsync(Login());
        Assert.Equal("typed", Assert.Single(state.Calls).Name);
    }

    [Fact]
    public void Generic_registration_requires_a_concrete_event_and_a_callback()
    {
        var options = new UAuthEvents();
        Assert.Throws<ArgumentException>(() => options.On<IAuthEventContext>(_ => Task.CompletedTask));
        Assert.Throws<ArgumentNullException>(() => options.On<UserLoggedInContext>((Func<UserLoggedInContext, Task>)null!));
    }

    [Fact]
    public async Task Reentry_is_suppressed_across_scopes_until_the_async_observer_completes()
    {
        var calls = new List<Guid>();
        var nested = Login();
        var first = Login();
        var concurrent = Login();
        var after = Login();
        var gate = new AsyncOperationGate("active observer", TimeSpan.FromSeconds(10));
        var ct = TestContext.Current.CancellationToken;
        UAuthEventDispatcher? nestedDispatcher = null;
        var options = new UAuthEvents();
        options.On<UserLoggedInContext>(async context =>
        {
            calls.Add(context.Metadata.EventId);
            if (ReferenceEquals(context, first))
            {
                await gate.ReachAsync(ct);
                await nestedDispatcher!.DispatchAsync(nested);
                throw new InvalidOperationException();
            }
        });
        await using var provider = Build(options, _ => { });
        await using var firstScope = provider.CreateAsyncScope();
        await using var otherScope = provider.CreateAsyncScope();
        nestedDispatcher = otherScope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>();

        var delivery = firstScope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>().DispatchAsync(first);
        try
        {
            await gate.WaitUntilReachedAsync(ct);
            await nestedDispatcher.DispatchAsync(concurrent);
        }
        finally
        {
            gate.Release();
            await delivery;
        }

        await nestedDispatcher.DispatchAsync(after);
        Assert.Equal(new[] { first.Metadata.EventId, concurrent.Metadata.EventId, after.Metadata.EventId }, calls);
    }

    private static ServiceProvider Build(UAuthEvents options, Action<IServiceCollection> configure)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton(sp => new UAuthEventSubscriptions(options, sp.GetServices<UAuthHandlerSubscription>()));
        services.AddScoped<UAuthEventDispatcher>();
        configure(services);
        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
    }

    private static UserLoggedInContext Login()
    {
        var data = new TestData();
        return new(new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow), data.Ids.DefaultTenant, data.Ids.DefaultUser, UAuthMode.PureOpaque);
    }

    private static UserLoggedOutContext Logout()
    {
        var data = new TestData();
        return new(new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow), data.Ids.DefaultTenant, data.Ids.DefaultUser, UAuthMode.PureOpaque);
    }

    private sealed class Observations
    {
        public List<(string Name, IAuthEventContext Context)> Calls { get; } = [];
        public List<ScopeDependency> Dependencies { get; } = [];
        public int Disposed { get; set; }
        public CancellationToken ObserverToken { get; set; }

        public Task Record(string name, IAuthEventContext context)
        {
            Calls.Add((name, context));
            return Task.CompletedTask;
        }
    }

    private sealed class ScopeDependency;

    private sealed class BothHandler : IUAuthEventHandler<UserLoggedInContext>, IUAuthEventHandler, IDisposable
    {
        private readonly Observations _state;

        public BothHandler(Observations state, ScopeDependency dependency)
        {
            _state = state;
            state.Dependencies.Add(dependency);
        }

        public Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken) => _state.Record("typed", context);
        public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken) => _state.Record("catch-all", context);
        public void Dispose() => _state.Disposed++;
    }

    private sealed class SecondHandler : IUAuthEventHandler<UserLoggedInContext>
    {
        private readonly Observations _state;

        public SecondHandler(Observations state) => _state = state;

        public async Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken)
        {
            await Task.Yield();
            await _state.Record("second", context);
        }
    }

    private sealed class LastHandler : IUAuthEventHandler
    {
        private readonly Observations _state;

        public LastHandler(Observations state) => _state = state;
        public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken) => _state.Record("last", context);
    }

    private sealed class FailingConstructor : IUAuthEventHandler<UserLoggedInContext>
    {
        public FailingConstructor() => throw new InvalidOperationException("private application data");
        public Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class ThrowingHandler : IUAuthEventHandler<UserLoggedInContext>
    {
        public Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken)
            => throw new InvalidOperationException("private application data");
    }

    private sealed class FailingTask : IUAuthEventHandler<UserLoggedInContext>
    {
        public async Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken)
        {
            await Task.Yield();
            throw new InvalidOperationException("private application data");
        }
    }

    private sealed class CanceledHandler : IUAuthEventHandler<UserLoggedInContext>
    {
        public Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken)
            => Task.FromCanceled(new CancellationToken(canceled: true));
    }

    private sealed class ObserverLog : ILogger<UAuthEventDispatcher>
    {
        public List<string> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel level, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            Entries.Add(formatter(state, exception) + exception);
            throw new InvalidOperationException("Diagnostic provider failed");
        }
    }
}
