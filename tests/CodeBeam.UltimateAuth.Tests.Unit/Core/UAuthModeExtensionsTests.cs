using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Core;

public class UAuthModeExtensionsTests
{
    [Theory]
    [InlineData(UAuthMode.PureOpaque, SurrogateKind.SessionId, true, false, false, null)]
    [InlineData(UAuthMode.Hybrid, SurrogateKind.SessionId, true, true, true, TokenFormat.Opaque)]
    [InlineData(UAuthMode.SemiHybrid, SurrogateKind.AccessToken, true, true, true, TokenFormat.Jwt)]
    [InlineData(UAuthMode.PureJwt, SurrogateKind.AccessToken, false, true, true, TokenFormat.Jwt)]
    public void Mode_ShouldExposeExpectedCharacteristics(
        UAuthMode mode,
        SurrogateKind primarySurrogate,
        bool supportsLineage,
        bool supportsAccessToken,
        bool supportsRefreshToken,
        TokenFormat? accessTokenFormat)
    {
        Assert.Equal(
            primarySurrogate,
            mode.GetPrimarySurrogateKind());

        Assert.Equal(
            supportsLineage,
            mode.SupportsSessionLineage());

        Assert.Equal(
            supportsAccessToken,
            mode.SupportsAccessToken());

        Assert.Equal(
            supportsRefreshToken,
            mode.SupportsRefreshToken());

        Assert.Equal(
            accessTokenFormat,
            mode.GetAccessTokenFormat());

        Assert.Equal(
            primarySurrogate == SurrogateKind.SessionId,
            mode.UsesSessionIdForAuthentication());
    }

    [Fact]
    public void UnsupportedMode_ShouldBeRejected()
    {
        var mode = (UAuthMode)int.MaxValue;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => mode.GetPrimarySurrogateKind());

        Assert.Throws<ArgumentOutOfRangeException>(
            () => mode.SupportsSessionLineage());

        Assert.Throws<ArgumentOutOfRangeException>(
            () => mode.SupportsAccessToken());

        Assert.Throws<ArgumentOutOfRangeException>(
            () => mode.SupportsRefreshToken());

        Assert.Throws<ArgumentOutOfRangeException>(
            () => mode.GetAccessTokenFormat());

        Assert.Throws<ArgumentOutOfRangeException>(
            () => mode.UsesSessionIdForAuthentication());
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque, true, false, false)]
    [InlineData(UAuthMode.Hybrid, true, true, true)]
    [InlineData(UAuthMode.SemiHybrid, false, true, true)]
    [InlineData(UAuthMode.PureJwt, false, true, true)]
    public void SupportsSurrogate_ShouldMatchMode(
    UAuthMode mode,
    bool sessionId,
    bool accessToken,
    bool refreshToken)
    {
        Assert.Equal(
            sessionId,
            mode.SupportsSurrogate(SurrogateKind.SessionId));

        Assert.Equal(
            accessToken,
            mode.SupportsSurrogate(SurrogateKind.AccessToken));

        Assert.Equal(
            refreshToken,
            mode.SupportsSurrogate(SurrogateKind.RefreshToken));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque, TokenFormat.Opaque, null, null)]
    [InlineData(UAuthMode.Hybrid, TokenFormat.Opaque, TokenFormat.Opaque, TokenFormat.Opaque)]
    [InlineData(UAuthMode.SemiHybrid, null, TokenFormat.Jwt, TokenFormat.Opaque)]
    [InlineData(UAuthMode.PureJwt, null, TokenFormat.Jwt ,TokenFormat.Opaque)]
    public void GetTokenFormat_ShouldMatchMode(UAuthMode mode, TokenFormat? sessionId, TokenFormat? accessToken, TokenFormat? refreshToken)
    {
        Assert.Equal(sessionId, mode.GetTokenFormat(SurrogateKind.SessionId));
        Assert.Equal(accessToken, mode.GetTokenFormat(SurrogateKind.AccessToken));
        Assert.Equal(refreshToken, mode.GetTokenFormat(SurrogateKind.RefreshToken));
    }

    [Fact]
    public void UnsupportedSurrogateKind_ShouldBeRejected()
    {
        var kind = (SurrogateKind)int.MaxValue;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => UAuthMode.Hybrid.SupportsSurrogate(kind));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => UAuthMode.Hybrid.GetTokenFormat(kind));
    }
}
