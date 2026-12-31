using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class LoginOrchestratorTests
{
    [Fact]
    public async Task Successful_login_should_return_success_result()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var result = await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user",
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Successful_login_should_create_session()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var result = await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user",
            }, ct: TestContext.Current.CancellationToken);

        result.SessionId.Should().NotBeNull();
    }

    [Fact]
    public async Task First_failed_login_should_record_attempt()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 3;
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        var factory = scope.ServiceProvider.GetRequiredService<IAuthenticationSecurityStateStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var state = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);
        state?.FailedAttempts.Should().Be(1);
    }

    [Fact]
    public async Task Successful_login_should_clear_failure_state()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 3;
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user", // valid password
            }, ct: TestContext.Current.CancellationToken);

        var factory = scope.ServiceProvider.GetRequiredService<IAuthenticationSecurityStateStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var state = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);
        state?.FailedAttempts.Should().Be(0);
    }

    [Fact]
    public async Task Invalid_password_should_fail_login()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var result = await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();
    }

    [Fact]
    public async Task Non_existent_user_should_fail_login_gracefully()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var result = await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "ghost",
                Secret = "whatever",
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();
    }

    [Fact]
    public async Task MaxFailedAttempts_one_should_lock_user_on_first_fail()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 1;
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        var factory = scope.ServiceProvider.GetRequiredService<IAuthenticationSecurityStateStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var state = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);

        state!.IsLocked(runtime.Clock.UtcNow).Should().BeTrue();
    }

    [Fact]
    public async Task Locked_user_should_not_login_even_with_correct_password()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 1;
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        var result = await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user",
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();
    }

    [Fact]
    public async Task Locked_user_should_not_increment_failed_attempts()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 1;
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        var factory = scope.ServiceProvider.GetRequiredService<IAuthenticationSecurityStateStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var state1 = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
            }, ct: TestContext.Current.CancellationToken);

        var state2 = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);
        state2?.FailedAttempts.Should().Be(state1!.FailedAttempts);
    }

    [Fact]
    public async Task MaxFailedAttempts_zero_should_disable_lockout()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 0;
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        for (int i = 0; i < 5; i++)
        {
            await orchestrator.LoginAsync(flow,
                new LoginRequest
                {
                    Identifier = "user",
                    Secret = "wrong",
                }, ct: TestContext.Current.CancellationToken);
        }

        var factory = scope.ServiceProvider.GetRequiredService<IAuthenticationSecurityStateStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var state = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);

        state?.IsLocked(runtime.Clock.UtcNow).Should().BeFalse();
        state?.FailedAttempts.Should().Be(5);
    }

    [Fact]
    public async Task Locked_user_failed_login_should_not_extend_lockout_duration()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Login.MaxFailedAttempts = 1;
            o.Login.LockoutDuration = TimeSpan.FromMinutes(15);
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        var factory = scope.ServiceProvider.GetRequiredService<IAuthenticationSecurityStateStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var state1 = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);

        var lockedUntil = state1!.LockedUntil;

        await orchestrator.LoginAsync(flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong",
            }, ct: TestContext.Current.CancellationToken);

        var state2 = await store.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password, ct: TestContext.Current.CancellationToken);
        state2?.LockedUntil.Should().Be(lockedUntil);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task Final_login_publishes_one_event_with_issuance_details(UAuthMode mode)
    {
        var captured = new List<UserLoggedInContext>();
        var allEvents = new List<IAuthEventContext>();

        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.AuthMode = mode;
            o.Events.OnAnyEvent = context =>
            {
                allEvents.Add(context);
                return Task.CompletedTask;
            };
            o.Events.OnUserLoggedIn = ctx =>
            {
                captured.Add(ctx);
                return Task.CompletedTask;
            };
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var httpContext = TestHttpContext.Create();
        httpContext.RequestServices = scope.ServiceProvider;
        var flow = await scope.ServiceProvider.GetRequiredService<IAuthFlowContextFactory>()
            .CreateAsync(httpContext, AuthFlowType.Login, TestContext.Current.CancellationToken);
        var now = runtime.Clock.UtcNow;
        var result = await orchestrator.LoginAsync(flow, PureJwtRequest(), TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess);
        var publication = Assert.Single(captured);
        Assert.Equal(flow.Tenant, publication.Tenant);
        Assert.Equal(TestUsers.User, publication.SubjectUserKey);
        Assert.Equal(mode, publication.EffectiveMode);
        Assert.Equal(now, publication.Metadata.OccurredAt);
        Assert.Equal(TimeSpan.Zero, publication.Metadata.OccurredAt.Offset);
        Assert.NotEqual(Guid.Empty, publication.Metadata.EventId);
        Assert.Same(publication.Metadata, Assert.Single(allEvents).Metadata);

        if (mode is UAuthMode.SemiHybrid or UAuthMode.PureJwt)
            Assert.Null(result.SessionId);
        else
            Assert.NotNull(result.SessionId);

        var store = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>().Create(flow.Tenant);
        var deviceId = Assert.IsType<DeviceId>(flow.Device.DeviceId);
        var lineage = await store.GetChainByDeviceAsync(publication.SubjectUserKey, deviceId, TestContext.Current.CancellationToken);
        if (mode == UAuthMode.PureJwt)
        {
            Assert.Null(lineage);
        }
        else
        {
            Assert.NotNull(lineage);
            Assert.NotNull(lineage.ActiveSessionId);
            if (result.SessionId is { } sessionId)
                Assert.Equal(sessionId, lineage.ActiveSessionId.Value);
        }
    }

    [Fact]
    public async Task Scoped_dispatchers_share_one_immutable_global_snapshot()
    {
        var calls = new List<string>();
        Func<IAuthEventContext, Task> original = _ => throw new InvalidOperationException();
        Func<IAuthEventContext, Task> modeCallback = _ =>
        {
            calls.Add("mode");
            return Task.CompletedTask;
        };
        Func<IAuthEventContext, Task> beforeResolution = _ =>
        {
            calls.Add("global");
            return Task.CompletedTask;
        };
        await using var runtime = await TestAuthRuntime.CreateAsync(options =>
        {
            options.AuthMode = UAuthMode.PureOpaque;
            options.Events.OnAnyEvent = original;
            options.ConfigureMode(UAuthMode.PureOpaque, effective => effective.Events.OnAnyEvent = modeCallback);
        });
        await using var firstScope = runtime.CreateAsyncScope();
        var options = firstScope.ServiceProvider.GetRequiredService<IOptions<UAuthServerOptions>>().Value;
        var flow = await runtime.CreateLoginFlowAsync();

        Assert.Same(original, options.Clone().Events.OnAnyEvent);
        Assert.NotSame(options.Events, flow.Options.Events);
        Assert.Same(modeCallback, flow.Options.Events.OnAnyEvent);

        options.Events.OnAnyEvent = beforeResolution;
        var dispatcher = firstScope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>();
        var snapshot = firstScope.ServiceProvider.GetRequiredService<UAuthEventSubscriptions>();
        Assert.Same(dispatcher, firstScope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>());

        options.Events.OnAnyEvent = original;
        options.Events.On<UserLoggedInContext>(_ =>
        {
            calls.Add("late");
            return Task.CompletedTask;
        });
        await using var secondScope = runtime.CreateAsyncScope();
        Assert.NotSame(dispatcher, secondScope.ServiceProvider.GetRequiredService<UAuthEventDispatcher>());
        Assert.Same(snapshot, secondScope.ServiceProvider.GetRequiredService<UAuthEventSubscriptions>());
        var result = await secondScope.ServiceProvider.GetRequiredService<ILoginOrchestrator>()
            .LoginAsync(flow, PureJwtRequest(), TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess);
        Assert.Equal(new[] { "global" }, calls);
    }

    [Fact]
    public async Task Nested_login_can_succeed_without_recursively_delivering_its_event()
    {
        var ct = TestContext.Current.CancellationToken;
        TestAuthRuntime? nestedRuntime = null;
        LoginResult? nestedResult = null;
        var calls = 0;
        await using var runtime = await CreatePureJwtRuntimeAsync(options =>
        {
            options.Events.OnUserLoggedIn = async _ =>
            {
                calls++;
                if (calls != 1)
                    return;

                await Task.Yield();
                await using var nestedScope = nestedRuntime!.CreateAsyncScope();
                var nestedFlow = await CreatePureJwtFlowAsync(nestedRuntime);
                nestedResult = await nestedScope.ServiceProvider.GetRequiredService<ILoginOrchestrator>()
                    .LoginAsync(nestedFlow, PureJwtRequest(), ct);
            };
        });
        nestedRuntime = runtime;
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>().LoginAsync(flow, PureJwtRequest(), ct);

        Assert.True(result.IsSuccess);
        Assert.NotNull(nestedResult);
        Assert.True(nestedResult.IsSuccess);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Request_cancellation_during_delivery_does_not_replace_completed_login()
    {
        using var request = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        CancellationToken? observerToken = null;
        await using var runtime = await CreatePureJwtRuntimeAsync(options =>
        {
            options.Events.OnAnyEvent = _ =>
            {
                request.Cancel();
                return Task.FromCanceled(request.Token);
            };
            options.Events.On<UserLoggedInContext>((_, ct) =>
            {
                observerToken = ct;
                return Task.CompletedTask;
            });
        });
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>()
            .LoginAsync(flow, PureJwtRequest(), request.Token);

        Assert.True(request.IsCancellationRequested);
        Assert.True(result.IsSuccess);
        Assert.Equal(CancellationToken.None, observerToken);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task Final_rejections_observe_resolved_subject_and_only_new_factor_lock(UAuthMode mode)
    {
        var observed = new List<IAuthEventContext>();
        await using var runtime = await TestAuthRuntime.CreateAsync(options =>
        {
            options.AuthMode = mode;
            options.Login.MaxFailedAttempts = 1;
            options.Login.IncludeFailureDetails = false;
            options.Events.On<UserLoginFailedContext>(_ => Task.FromException(new InvalidOperationException()));
            options.Events.On<UserLoginFailedContext>(context => Record(context));
            options.Events.On<AccountLockedContext>(context => Record(context));
        });

        await using var scope = runtime.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var http = TestHttpContext.Create();
        http.RequestServices = services;
        var ct = TestContext.Current.CancellationToken;
        var flow = await services.GetRequiredService<IAuthFlowContextFactory>().CreateAsync(http, AuthFlowType.Login, ct);
        var orchestrator = services.GetRequiredService<ILoginOrchestrator>();

        var unknown = await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "not-a-seeded-identifier",
            Secret = "invalid",
            RequestTokens = true
        }, ct);
        var missingSubject = Assert.IsType<UserLoginFailedContext>(Assert.Single(observed));
        Assert.Null(missingSubject.SubjectUserKey);

        var known = await orchestrator.LoginAsync(flow, PureJwtRequest(secret: "invalid"), ct);
        var alreadyLocked = await orchestrator.LoginAsync(flow, PureJwtRequest(), ct);

        Assert.False(known.IsSuccess);
        Assert.Equal(unknown.FailureReason, known.FailureReason);
        Assert.Equal(unknown.FailureReason, alreadyLocked.FailureReason);
        Assert.Collection(observed,
            item => Assert.Same(missingSubject, item),
            item =>
            {
                var failed = Assert.IsType<UserLoginFailedContext>(item);
                Assert.Equal(flow.Tenant, failed.Tenant);
                Assert.Equal(mode, failed.EffectiveMode);
                Assert.Equal(TestUsers.User, failed.SubjectUserKey);
            },
            item =>
            {
                var locked = Assert.IsType<AccountLockedContext>(item);
                Assert.Equal(flow.Tenant, locked.Tenant);
                Assert.Equal(TestUsers.User, locked.SubjectUserKey);
                Assert.Equal(AuthenticationSecurityScope.Factor, locked.Scope);
                Assert.Equal(CredentialType.Password, locked.CredentialType);
                Assert.Equal(runtime.Clock.UtcNow + flow.Options.Login.LockoutDuration, locked.LockedUntil);
            },
            item => Assert.Equal(TestUsers.User, Assert.IsType<UserLoginFailedContext>(item).SubjectUserKey));
        Assert.Equal(observed.Count, observed.Select(item => item.Metadata.EventId).Distinct().Count());

        Task Record(IAuthEventContext context)
        {
            observed.Add(context);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Failed_lockout_persistence_publishes_neither_failure_nor_lockout()
    {
        var ct = TestContext.Current.CancellationToken;
        var error = new InvalidOperationException("The security-state write failed.");
        var tenant = TenantKeys.Single;
        var account = AuthenticationSecurityState.CreateAccount(tenant, TestUsers.User);
        var factor = AuthenticationSecurityState.CreateFactor(tenant, TestUsers.User, CredentialType.Password);
        var store = new Mock<IAuthenticationSecurityStateStore>(MockBehavior.Strict);
        store.Setup(service => service.GetAsync(TestUsers.User, AuthenticationSecurityScope.Account, null,
            It.IsAny<CancellationToken>())).ReturnsAsync(account);
        store.Setup(service => service.GetAsync(TestUsers.User, AuthenticationSecurityScope.Factor, CredentialType.Password,
            It.IsAny<CancellationToken>())).ReturnsAsync(factor);
        store.Setup(service => service.UpdateAsync(It.IsAny<AuthenticationSecurityState>(), factor.SecurityVersion,
            It.IsAny<CancellationToken>())).ThrowsAsync(error);
        var factory = new Mock<IAuthenticationSecurityStateStoreFactory>(MockBehavior.Strict);
        factory.Setup(service => service.Create(tenant)).Returns(store.Object);
        var observed = new List<IAuthEventContext>();

        await using var runtime = await TestAuthRuntime.CreateAsync(options =>
        {
            options.Login.MaxFailedAttempts = 1;
            options.Events.OnAnyEvent = context =>
            {
                observed.Add(context);
                return Task.CompletedTask;
            };
        }, services =>
        {
            services.RemoveAll<IAuthenticationSecurityStateStoreFactory>();
            services.AddSingleton(factory.Object);
        });
        var flow = await runtime.CreateLoginFlowAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            orchestrator.LoginAsync(flow, PureJwtRequest(secret: "invalid"), ct));

        Assert.Same(error, thrown);
        Assert.Empty(observed);
    }

    [Fact]
    public async Task Preview_is_not_a_login_failure_but_can_establish_a_factor_lock()
    {
        var observed = new List<IAuthEventContext>();
        await using var runtime = await TestAuthRuntime.CreateAsync(options =>
        {
            options.Login.MaxFailedAttempts = 1;
            options.Events.OnAnyEvent = context =>
            {
                observed.Add(context);
                return Task.CompletedTask;
            };
        });

        var flow = await runtime.CreateLoginFlowAsync();
        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<IInternalLoginOrchestrator>()
            .LoginAsync(flow, PureJwtRequest(secret: "invalid"),
                new LoginExecutionOptions { Mode = LoginExecutionMode.Preview }, TestContext.Current.CancellationToken);

        Assert.False(result.IsSuccess);
        Assert.IsType<AccountLockedContext>(Assert.Single(observed));
    }

    [Fact]
    public async Task Login_success_should_trigger_OnAnyEvent()
    {
        var count = 0;

        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Events.OnAnyEvent = _ =>
            {
                count++;
                return Task.CompletedTask;
            };
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "user",
            Secret = "user",
        }, ct: TestContext.Current.CancellationToken);

        count.Should().Be(1);
    }

    [Fact]
    public async Task Event_handler_exception_should_not_break_login_flow()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Events.OnUserLoggedIn = _ => throw new Exception("boom");
        });

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var result = await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "user",
            Secret = "user",
        }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Login_With_Execution_Context_Should_Create_Session_For_Overridden_Device()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        await using var scope = runtime.CreateAsyncScope();

        var flowService = scope.ServiceProvider.GetRequiredService<IUAuthFlowService>();
        var sessionStoreFactory = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

        var flow = await runtime.CreateLoginFlowAsync();
        var overriddenDevice = TestDevice.Alternative();

        var execution = new AuthExecutionContext
        {
            EffectiveApplicationProfile = UAuthApplicationProfile.BlazorWasm,
            Device = overriddenDevice
        };

        var result = await flowService.LoginAsync(
            flow,
            execution,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user"
            }, CancellationToken.None);

        result.IsSuccess.Should().BeTrue();
        result.SessionId.Should().NotBeNull();

        var sessionStore = sessionStoreFactory.Create(TenantKeys.Single);
        var session = await sessionStore.GetSessionAsync(result.SessionId!.Value, ct: TestContext.Current.CancellationToken);

        session.Should().NotBeNull();
        session!.Device.DeviceId.Should().Be(overriddenDevice.DeviceId);

        var chainStore = sessionStoreFactory.Create(TenantKeys.Single);
        var chain = await chainStore.GetChainByDeviceAsync(TestUsers.User, (DeviceId)overriddenDevice.DeviceId!, ct: TestContext.Current.CancellationToken);

        chain.Should().NotBeNull();
        chain!.Device.DeviceId.Should().Be(overriddenDevice.DeviceId);
    }

    [Fact]
    public async Task Internal_Login_Should_Respect_LoginExecutionOptions()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        await using var scope = runtime.CreateAsyncScope();

        var service = scope.ServiceProvider.GetRequiredService<IUAuthInternalFlowService>();
        var flow = await runtime.CreateLoginFlowAsync();

        var options = new LoginExecutionOptions
        {
            
        };

        var result = await service.LoginAsync(
            flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user"
            },
            options, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public async Task Concurrent_First_Logins_FromDifferentDevices_ShouldCreateSingleRootAndDifferentChains()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        var user = await runtime.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        await using var scope = runtime.CreateAsyncScope();
        var storeFactory = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();
        var store = storeFactory.Create(TenantKeys.Single);
        var rootBefore = await store.GetActiveRootByUserAsync(user.UserKey, ct: TestContext.Current.CancellationToken);

        rootBefore.Should().BeNull();

        var flowA = await runtime.CreateLoginFlowAsync();
        var flowB = await runtime.CreateLoginFlowAsync();

        var executionA = new AuthExecutionContext
        {
            EffectiveApplicationProfile = UAuthApplicationProfile.BlazorWasm,
            Device = TestDevice.Default()
        };

        var executionB = new AuthExecutionContext
        {
            EffectiveApplicationProfile = UAuthApplicationProfile.BlazorWasm,
            Device = TestDevice.Alternative()
        };

        var requestA = new LoginRequest
        {
            Identifier = user.Identifier,
            Secret = user.Secret
        };

        var requestB = new LoginRequest
        {
            Identifier = user.Identifier,
            Secret = user.Secret
        };

        var taskA = runtime.LoginAsync(flowA, executionA, requestA, ct: TestContext.Current.CancellationToken);
        var taskB = runtime.LoginAsync(flowB, executionB, requestB, ct: TestContext.Current.CancellationToken);

        var results = await Task.WhenAll(taskA, taskB);

        results.Should().OnlyContain(x => x.IsSuccess);

        results[0].SessionId.Should().NotBeNull();
        results[1].SessionId.Should().NotBeNull();

        results[0].SessionId.Should().NotBe(results[1].SessionId);

        var sessionA =
            await store.GetSessionAsync(
                results[0].SessionId!.Value, ct: TestContext.Current.CancellationToken);

        var sessionB =
            await store.GetSessionAsync(
                results[1].SessionId!.Value, ct: TestContext.Current.CancellationToken);

        sessionA.Should().NotBeNull();
        sessionB.Should().NotBeNull();

        sessionA!.ChainId.Should()
            .NotBe(sessionB!.ChainId);

        var chainA =
            await store.GetChainAsync(
                sessionA.ChainId, ct: TestContext.Current.CancellationToken);

        var chainB =
            await store.GetChainAsync(
                sessionB.ChainId, ct: TestContext.Current.CancellationToken);

        chainA.Should().NotBeNull();
        chainB.Should().NotBeNull();

        chainA!.RootId.Should()
            .Be(chainB!.RootId);

        var activeRoot =
            await store.GetActiveRootByUserAsync(
                user.UserKey, ct: TestContext.Current.CancellationToken);

        activeRoot.Should().NotBeNull();

        activeRoot!.RootId.Should()
            .Be(chainA.RootId);

        activeRoot.RootId.Should()
            .Be(chainB.RootId);
    }

    [Fact]
    public async Task Concurrent_First_Logins_FromSameDevice_ShouldCreateSingleRootAndSingleChain()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        //
        // Fresh user: no Root, Chain or Session exists.
        //
        var user =
            await runtime.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await using var scope = runtime.CreateAsyncScope();
        var storeFactory =
            scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

        var store =
            storeFactory.Create(TenantKeys.Single);

        var rootBefore =
            await store.GetActiveRootByUserAsync(
                user.UserKey, ct: TestContext.Current.CancellationToken);

        rootBefore.Should().BeNull();

        var flowA =
            await runtime.CreateLoginFlowAsync();

        var flowB =
            await runtime.CreateLoginFlowAsync();

        //
        // Exactly the same device identity for both requests.
        //
        var device =
            TestDevice.Default();

        var executionA = new AuthExecutionContext
        {
            EffectiveApplicationProfile =
                UAuthApplicationProfile.BlazorWasm,

            Device = device
        };

        var executionB = new AuthExecutionContext
        {
            EffectiveApplicationProfile =
                UAuthApplicationProfile.BlazorWasm,

            Device = device
        };

        var requestA = new LoginRequest
        {
            Identifier = user.Identifier,
            Secret = user.Secret
        };

        var requestB = new LoginRequest
        {
            Identifier = user.Identifier,
            Secret = user.Secret
        };

        //
        // Separate DI scopes, representing separate requests.
        //
        var taskA =
            runtime.LoginAsync(
                flowA,
                executionA,
                requestA, ct: TestContext.Current.CancellationToken);

        var taskB =
            runtime.LoginAsync(
                flowB,
                executionB,
                requestB, ct: TestContext.Current.CancellationToken);

        var results =
            await Task.WhenAll(
                taskA,
                taskB);

        results.Should()
            .OnlyContain(x => x.IsSuccess);

        results[0].SessionId.Should().NotBeNull();
        results[1].SessionId.Should().NotBeNull();

        var sessionA =
            await store.GetSessionAsync(
                results[0].SessionId!.Value, ct: TestContext.Current.CancellationToken);

        var sessionB =
            await store.GetSessionAsync(
                results[1].SessionId!.Value, ct: TestContext.Current.CancellationToken);

        sessionA.Should().NotBeNull();
        sessionB.Should().NotBeNull();

        //
        // Same device must represent the same device lifecycle.
        //
        sessionA!.ChainId.Should()
            .Be(sessionB!.ChainId);

        var chain =
            await store.GetChainAsync(
                sessionA.ChainId, ct: TestContext.Current.CancellationToken);

        chain.Should().NotBeNull();

        //
        // Only one authentication Root must exist/be active.
        //
        var activeRoot =
            await store.GetActiveRootByUserAsync(
                user.UserKey, ct: TestContext.Current.CancellationToken);

        activeRoot.Should().NotBeNull();

        chain!.RootId.Should()
            .Be(activeRoot!.RootId);
    }

    [Fact]
    public async Task Unsupported_credential_type_should_be_rejected()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var unsupported = (CredentialType)int.MaxValue;

        var request = new LoginRequest
        {
            Identifier = "user",
            Secret = "user",
            CredentialType = unsupported
        };

        Func<Task> act = async () =>
            await orchestrator.LoginAsync(flow, request);

        await act.Should()
            .ThrowAsync<UAuthValidationException>();
    }

    [Fact]
    public async Task Unsupported_credential_type_should_not_affect_password_lockout()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var request = new LoginRequest
        {
            Identifier = "user",
            Secret = "wrong",
            CredentialType = (CredentialType)int.MaxValue
        };

        Func<Task> act = async () =>
            await orchestrator.LoginAsync(flow, request);

        await act.Should().ThrowAsync<UAuthValidationException>();

        var factory = scope.ServiceProvider
            .GetRequiredService<IAuthenticationSecurityStateStoreFactory>();

        var store = factory.Create(TenantKeys.Single);

        var state = await store.GetAsync(
            TestUsers.User,
            AuthenticationSecurityScope.Factor,
            CredentialType.Password, ct: TestContext.Current.CancellationToken);

        (state?.FailedAttempts ?? 0).Should().Be(0);
    }


    [Fact]
    public async Task UnknownIdentifier_ShouldPerformOneDummyVerification()
    {
        var hasher = new CountingPasswordHasher();
        await using var runtime = await CreateCountingRuntimeAsync(hasher);

        var flow = await runtime.CreateLoginFlowAsync();

        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>().LoginAsync(
            flow,
            new LoginRequest
            {
                Identifier = "nonexistent-user",
                Secret = "incorrect-password"
            },
            ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();

        hasher.HashCount.Should().Be(1);
        hasher.DummyCount.Should().Be(1);
        hasher.RealCount.Should().Be(0);
    }

    [Fact]
    public async Task WrongPassword_ShouldPerformRealVerificationWithoutDummy()
    {
        var hasher = new CountingPasswordHasher();
        await using var runtime = await CreateCountingRuntimeAsync(hasher);

        var flow = await runtime.CreateLoginFlowAsync();

        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>().LoginAsync(
            flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "incorrect-password"
            },
            ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();

        hasher.HashCount.Should().Be(0);
        hasher.RealCount.Should().Be(1);
        hasher.DummyCount.Should().Be(0);
    }

    [Fact]
    public async Task AlreadyLockedUser_ShouldPerformDummyVerification()
    {
        var hasher = new CountingPasswordHasher();

        await using var runtime = await CreateCountingRuntimeAsync(
            hasher,
            options => options.Login.MaxFailedAttempts = 1);

        var flow = await runtime.CreateLoginFlowAsync();

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        await orchestrator.LoginAsync(
            flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "wrong-password"
            },
            ct: TestContext.Current.CancellationToken);

        // Ignore the verification which caused the lockout.
        hasher.Reset();

        var result = await orchestrator.LoginAsync(
            flow,
            new LoginRequest
            {
                Identifier = "user",
                Secret = "user"
            },
            ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();

        hasher.RealCount.Should().Be(0);
        hasher.DummyCount.Should().Be(1);
    }

    [Fact]
    public async Task PureJwt_login_should_issue_jwt_and_refresh_token_without_session()
    {
        await using var runtime = await CreatePureJwtRuntimeAsync();
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var result = await orchestrator.LoginAsync(
            flow,
            PureJwtRequest(),
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
        result.SessionId.Should().BeNull();

        result.AccessToken.Should().NotBeNull();
        result.AccessToken!.Format.Should().Be(TokenFormat.Jwt);
        result.AccessToken.Token.Should().NotBeNullOrWhiteSpace();
        result.AccessToken.SessionId.Should().BeNull();

        result.RefreshToken.Should().NotBeNull();
        result.RefreshToken!.Token.Should().NotBeNullOrWhiteSpace();
        result.RefreshToken.ExpiresAt.Should().BeAfter(runtime.Clock.UtcNow);
    }

    [Fact]
    public async Task PureJwt_login_should_not_use_session_infrastructure()
    {
        var sessionStoreFactory =
            new Moq.Mock<ISessionStoreFactory>(Moq.MockBehavior.Strict);

        var sessionOrchestrator =
            new Moq.Mock<ISessionOrchestrator>(Moq.MockBehavior.Strict);

        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServices: services =>
            {
                services.Replace(
                    ServiceDescriptor.Singleton(
                        sessionStoreFactory.Object));

                services.Replace(
                    ServiceDescriptor.Singleton(
                        sessionOrchestrator.Object));
            });

        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var result = await orchestrator.LoginAsync(
            flow,
            PureJwtRequest(),
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
        result.SessionId.Should().BeNull();

        sessionStoreFactory.VerifyNoOtherCalls();
        sessionOrchestrator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task PureJwt_preview_should_not_issue_credentials_or_publish()
    {
        var observed = new List<IAuthEventContext>();
        await using var runtime = await CreatePureJwtRuntimeAsync(options =>
        {
            options.Events.OnAnyEvent = context =>
            {
                observed.Add(context);
                return Task.CompletedTask;
            };
        });
        var flow = await CreatePureJwtFlowAsync(runtime);

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<IInternalLoginOrchestrator>();

        var result = await orchestrator.LoginAsync(
            flow,
            PureJwtRequest(),
            new LoginExecutionOptions
            {
                Mode = LoginExecutionMode.Preview
            },
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
        result.SessionId.Should().BeNull();
        result.AccessToken.Should().BeNull();
        result.RefreshToken.Should().BeNull();
        Assert.Empty(observed);
    }

    [Fact]
    public async Task PureJwt_invalid_password_publishes_rejection_without_issuing_credentials()
    {
        var observed = new List<IAuthEventContext>();
        await using var runtime = await CreatePureJwtRuntimeAsync(options =>
        {
            options.Events.OnAnyEvent = context =>
            {
                observed.Add(context);
                return Task.CompletedTask;
            };
        });
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var result = await orchestrator.LoginAsync(
            flow,
            PureJwtRequest(secret: "incorrect-password"),
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();
        result.SessionId.Should().BeNull();
        result.AccessToken.Should().BeNull();
        result.RefreshToken.Should().BeNull();
        Assert.IsType<UserLoginFailedContext>(Assert.Single(observed));
    }

    [Fact]
    public async Task PureJwt_token_issuance_failure_does_not_publish()
    {
        var ct = TestContext.Current.CancellationToken;
        var failure = new InvalidOperationException("Simulated token issuer failure.");
        var issuer = new Mock<ITokenIssuer>(MockBehavior.Strict);
        issuer.Setup(tokens => tokens.IssueAccessTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(), ct))
            .ThrowsAsync(failure);

        var observed = new List<IAuthEventContext>();
        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServer: options =>
            {
                options.Events.OnAnyEvent = context =>
                {
                    observed.Add(context);
                    return Task.CompletedTask;
                };
            },
            configureServices: services =>
            {
                services.RemoveAll<ITokenIssuer>();
                services.AddSingleton(issuer.Object);
            });
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => orchestrator.LoginAsync(flow, PureJwtRequest(), ct));

        Assert.Same(failure, error);
        Assert.Empty(observed);
    }

    [Fact]
    public async Task PureJwt_commit_without_token_request_should_reject_early()
    {
        await using var runtime = await CreatePureJwtRuntimeAsync();
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var act = () => orchestrator.LoginAsync(
            flow,
            PureJwtRequest(requestTokens: false),
            TestContext.Current.CancellationToken);

        var exception = await act.Should().ThrowAsync<UAuthValidationException>();
        exception.Which.Code.Should().Be("jwt_mode_requires_token_delivery");
    }

    [Fact]
    public async Task Preview_WhenAuthenticationStateIsNoLongerCurrent_RejectsLogin()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var baseline = await CreatePureJwtRuntimeAsync();

        await using var baselineScope = baseline.CreateAsyncScope();
        var originalProvider = baselineScope.ServiceProvider
            .GetRequiredService<IUserRuntimeStateProvider>();

        var originalState = await originalProvider.GetAsync(
            TenantKeys.Single,
            TestUsers.User,
            ct);

        Assert.NotNull(originalState);
        Assert.True(originalState.Exists);
        Assert.True(originalState.CanAuthenticate);
        Assert.False(originalState.IsDeleted);

        var users = new Mock<IUserRuntimeStateProvider>();

        var eventCount = 0;

        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServer: options =>
            {
                options.Events.OnUserLoggedIn = _ =>
                {
                    eventCount++;
                    return Task.CompletedTask;
                };
            },
            configureServices: services =>
            {
                services.RemoveAll<IUserRuntimeStateProvider>();

                services.AddSingleton<IUserRuntimeStateProvider>(
                    users.Object);
            });

        var flow = await CreatePureJwtFlowAsync(runtime);

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider
            .GetRequiredService<IInternalLoginOrchestrator>();

        // Configure the sequence after runtime initialization.
        users.Invocations.Clear();

        users.SetupSequence(x => x.GetAsync(
                TenantKeys.Single,
                TestUsers.User,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(originalState)
            .ReturnsAsync((UserRuntimeRecord?)null);

        var result = await orchestrator.LoginAsync(
            flow,
            PureJwtRequest(),
            new LoginExecutionOptions
            {
                Mode = LoginExecutionMode.Preview
            },
            ct);

        Assert.False(result.IsSuccess);
        Assert.False(result.RequiresContinuation);

        Assert.Null(result.SessionId);
        Assert.Null(result.AccessToken);
        Assert.Null(result.RefreshToken);

        Assert.Equal(0, eventCount);

        users.Verify(x => x.GetAsync(
                TenantKeys.Single,
                TestUsers.User,
                ct),
            Times.Exactly(2));

        users.Verify(x => x.TryAcquireAuthenticationFenceAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task Commit_WhenAuthenticationFenceIsRejected_DoesNotIssueAuthentication()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var baseline = await CreatePureJwtRuntimeAsync();

        await using var baselineScope = baseline.CreateAsyncScope();
        var originalProvider = baselineScope.ServiceProvider
            .GetRequiredService<IUserRuntimeStateProvider>();

        var originalState = await originalProvider.GetAsync(
            TenantKeys.Single,
            TestUsers.User,
            ct);

        Assert.NotNull(originalState);

        var users = new Mock<IUserRuntimeStateProvider>();

        users.Setup(x => x.GetAsync(
                TenantKeys.Single,
                TestUsers.User,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(originalState);

        users.Setup(x => x.TryAcquireAuthenticationFenceAsync(
                TenantKeys.Single,
                TestUsers.User,
                originalState.SecurityVersion,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var tokens = new Mock<ITokenIssuer>(
            MockBehavior.Strict);

        var claims = new Mock<IUserClaimsProvider>(
            MockBehavior.Strict);

        var eventCount = 0;

        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServer: options =>
            {
                options.Events.OnUserLoggedIn = _ =>
                {
                    eventCount++;
                    return Task.CompletedTask;
                };
            },
            configureServices: services =>
            {
                services.RemoveAll<IUserRuntimeStateProvider>();
                services.RemoveAll<ITokenIssuer>();
                services.RemoveAll<IUserClaimsProvider>();

                services.AddSingleton<IUserRuntimeStateProvider>(
                    users.Object);

                services.AddSingleton<ITokenIssuer>(
                    tokens.Object);

                services.AddSingleton<IUserClaimsProvider>(
                    claims.Object);
            });

        var flow = await CreatePureJwtFlowAsync(runtime);

        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>()
            .LoginAsync(
                flow,
                PureJwtRequest(),
                ct);

        Assert.False(result.IsSuccess);
        Assert.False(result.RequiresContinuation);

        Assert.Null(result.SessionId);
        Assert.Null(result.AccessToken);
        Assert.Null(result.RefreshToken);

        Assert.Equal(0, eventCount);

        users.Verify(x => x.TryAcquireAuthenticationFenceAsync(
                TenantKeys.Single,
                TestUsers.User,
                originalState.SecurityVersion,
                ct),
            Times.Once);

        tokens.VerifyNoOtherCalls();
        claims.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("authentication_security_state_changed", false)]
    [InlineData("authentication_security_state_changed", true)]
    [InlineData("user_not_available_for_authentication", false)]
    [InlineData("user_not_available_for_authentication", true)]
    [InlineData("session_root_owner_security_version_mismatch", false)]
    [InlineData("session_root_owner_security_version_mismatch", true)]
    public async Task Commit_WhenLifecycleConflictOccurs_ReturnsSafeLoginFailure(string conflictCode, bool includeFailureDetails)
    {
        var ct = TestContext.Current.CancellationToken;

        var atomic = new Mock<IUAuthAtomicExecutor>(
            MockBehavior.Strict);

        var failure = new UAuthConflictException(conflictCode);

        atomic.Setup(x => x.ExecuteAsync<LoginResult>(
                It.IsAny<Func<CancellationToken, Task<LoginResult>>>(),
                UAuthAtomicRequirement.Default,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure);

        var eventCount = 0;

        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServer: options =>
            {
                options.Login.IncludeFailureDetails =
                    includeFailureDetails;

                options.Events.OnUserLoggedIn = _ =>
                {
                    eventCount++;
                    return Task.CompletedTask;
                };
            },
            configureServices: services =>
            {
                services.RemoveAll<IUAuthAtomicExecutor>();

                services.AddSingleton<IUAuthAtomicExecutor>(
                    atomic.Object);
            });

        var flow = await CreatePureJwtFlowAsync(runtime);

        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>()
            .LoginAsync(
                flow,
                PureJwtRequest(),
                ct);

        Assert.False(result.IsSuccess);
        Assert.False(result.RequiresContinuation);

        Assert.Equal(
            AuthFailureReason.InvalidCredentials,
            result.FailureReason);

        Assert.Null(result.SessionId);
        Assert.Null(result.AccessToken);
        Assert.Null(result.RefreshToken);
        Assert.Null(result.LockoutUntilUtc);
        Assert.Null(result.RemainingAttempts);

        Assert.Equal(0, eventCount);

        atomic.Verify(x => x.ExecuteAsync<LoginResult>(
                It.IsAny<Func<CancellationToken, Task<LoginResult>>>(),
                UAuthAtomicRequirement.Default,
                ct),
            Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Publication_waits_for_the_atomic_executor_and_ignores_discarded_attempts(bool failAtBoundary)
    {
        var ct = TestContext.Current.CancellationToken;
        var observed = new List<UserLoggedInContext>();
        var failure = new InvalidOperationException("Atomic boundary did not complete.");
        TestClock? clock = null;
        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServer: options =>
            {
                options.Token.IssueRefreshToken = false;
                options.Events.OnUserLoggedIn = context =>
                {
                    observed.Add(context);
                    return Task.CompletedTask;
                };
            },
            configureServices: services =>
            {
                services.RemoveAll<IUAuthAtomicExecutor>();
                services.AddScoped<InMemoryUAuthAtomicExecutor>();
                services.AddScoped<IUAuthAtomicExecutor>(provider =>
                {
                    var inner = provider.GetRequiredService<InMemoryUAuthAtomicExecutor>();
                    var atomic = new Mock<IUAuthAtomicExecutor>(MockBehavior.Strict);
                    atomic.Setup(executor => executor.ExecuteAsync<LoginResult>(
                            It.IsAny<Func<CancellationToken, Task<LoginResult>>>(),
                            UAuthAtomicRequirement.Default,
                            ct))
                        .Returns(async (Func<CancellationToken, Task<LoginResult>> issue, UAuthAtomicRequirement requirement, CancellationToken token) =>
                        {
                            Assert.True((await inner.ExecuteAsync(issue, requirement, token)).IsSuccess);
                            Assert.Empty(observed);
                            if (failAtBoundary)
                                throw failure;

                            // Model another invocation by the executor before it returns.
                            var retried = await inner.ExecuteAsync(issue, requirement, token);
                            Assert.Empty(observed);
                            clock!.Advance(TimeSpan.FromSeconds(5));
                            return retried;
                        });
                    return atomic.Object;
                });
            });
        var flow = await CreatePureJwtFlowAsync(runtime);
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        clock = runtime.Clock;
        var startedAt = clock.UtcNow;

        if (failAtBoundary)
        {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(
                () => orchestrator.LoginAsync(flow, PureJwtRequest(), ct));
            Assert.Same(failure, error);
            Assert.Empty(observed);
        }
        else
        {
            Assert.True((await orchestrator.LoginAsync(flow, PureJwtRequest(), ct)).IsSuccess);
            Assert.Equal(startedAt.AddSeconds(5), Assert.Single(observed).Metadata.OccurredAt);
        }
    }

    [Fact]
    public async Task Commit_WhenUnrelatedConflictOccurs_PropagatesException()
    {
        var ct = TestContext.Current.CancellationToken;

        var atomic = new Mock<IUAuthAtomicExecutor>(
            MockBehavior.Strict);

        var failure = new UAuthConflictException(
            "unexpected_persistence_conflict");

        atomic.Setup(x => x.ExecuteAsync<LoginResult>(
                It.IsAny<Func<CancellationToken, Task<LoginResult>>>(),
                UAuthAtomicRequirement.Default,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure);

        var eventCount = 0;

        await using var runtime = await CreatePureJwtRuntimeAsync(
            configureServer: options =>
            {
                options.Events.OnUserLoggedIn = _ =>
                {
                    eventCount++;
                    return Task.CompletedTask;
                };
            },
            configureServices: services =>
            {
                services.RemoveAll<IUAuthAtomicExecutor>();

                services.AddSingleton<IUAuthAtomicExecutor>(
                    atomic.Object);
            });

        var flow = await CreatePureJwtFlowAsync(runtime);

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();

        var exception = await Assert.ThrowsAsync<UAuthConflictException>(
            () => orchestrator.LoginAsync(
                flow,
                PureJwtRequest(),
                ct));

        Assert.Same(failure, exception);

        Assert.Equal(
            "unexpected_persistence_conflict",
            exception.Code);

        Assert.Equal(0, eventCount);
    }


    private sealed class CountingPasswordHasher : IUAuthPasswordHasher
    {
        private readonly TestPasswordHasher _inner = new();

        private int _hashCount;
        private int _realCount;
        private int _dummyCount;

        public int HashCount => Volatile.Read(ref _hashCount);
        public int RealCount => Volatile.Read(ref _realCount);
        public int DummyCount => Volatile.Read(ref _dummyCount);

        public PasswordHash Hash(string password)
        {
            Interlocked.Increment(ref _hashCount);
            return _inner.Hash(password);
        }

        public bool Verify(PasswordHash hash, string secret)
        {
            if (hash.Hash.StartsWith("TEST::", StringComparison.Ordinal) &&
                hash.Hash.Length == "TEST::".Length + 64)
            {
                Interlocked.Increment(ref _dummyCount);
            }
            else
            {
                Interlocked.Increment(ref _realCount);
            }

            return _inner.Verify(hash, secret);
        }

        public bool NeedsRehash(PasswordHash hash)
            => _inner.NeedsRehash(hash);

        public void Reset()
        {
            Interlocked.Exchange(ref _hashCount, 0);
            Interlocked.Exchange(ref _realCount, 0);
            Interlocked.Exchange(ref _dummyCount, 0);
        }
    }

    private static async Task<TestAuthRuntime> CreateCountingRuntimeAsync(CountingPasswordHasher hasher, Action<UAuthServerOptions>? configureServer = null)
    {
        var runtime = await TestAuthRuntime.CreateAsync(
            configureServer: configureServer,
            configureServices: services =>
            {
                services.RemoveAll<IUAuthPasswordHasher>();
                services.AddSingleton<IUAuthPasswordHasher>(hasher);
            });

        // SeedRunner may create password hashes.
        // Count only the login operation.
        hasher.Reset();

        return runtime;
    }

    private static async Task<AuthFlowContext> CreatePureJwtFlowAsync(TestAuthRuntime runtime)
    {
        var initial = await runtime.CreateLoginFlowAsync();

        await using var scope = runtime.CreateAsyncScope();
        var factory = scope.ServiceProvider.GetRequiredService<IAuthFlowContextFactory>();

        var flow = await factory.RecreateWithApplicationProfileAsync(initial, UAuthApplicationProfile.Api, TestContext.Current.CancellationToken);

        flow.EffectiveMode.Should().Be(UAuthMode.PureJwt);

        return flow;
    }

    private static Task<TestAuthRuntime> CreatePureJwtRuntimeAsync(Action<UAuthServerOptions>? configureServer = null, Action<IServiceCollection>? configureServices = null)
    {
        return TestAuthRuntime.CreateAsync(
            configureServer: options =>
            {
                options.AuthMode = UAuthMode.PureJwt;

                configureServer?.Invoke(options);
            },
            configureServices: configureServices);
    }

    private static LoginRequest PureJwtRequest(string secret = "user", bool requestTokens = true)
        => new()
        {
            Identifier = "user",
            Secret = secret,
            CredentialType = CredentialType.Password,
            RequestTokens = requestTokens
        };
}
