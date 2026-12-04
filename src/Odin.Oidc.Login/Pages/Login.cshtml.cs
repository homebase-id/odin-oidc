using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.RateLimiting;
using Odin.Core.Util;
using Odin.Oidc.Login.Flow;
using Odin.Oidc.Login.Hydra;
using Odin.Oidc.Login.Registration;
using Odin.Oidc.Login.YouAuth;

namespace Odin.Oidc.Login.Pages;

/// <summary>
/// Hydra's login hand-off. GET: accept at once when Hydra already knows the user, else ask which
/// identity. POST: start the YouAuth flow at that identity, remembering the challenge in the flow
/// cookie so the callback can answer it.
/// </summary>
[EnableRateLimiting(FormPostLimiter.Policy)]
public sealed class LoginModel(HydraAdminClient hydra, YouAuthClient youAuth, LoginFlowCookie cookie, ILogger<LoginModel> logger) : PageModel
{
    /// <summary>
    /// The domain typed last time, so the owner only clicks Continue. A convenience, not a session:
    /// it grants nothing, and the relying party's login hint wins over it.
    /// </summary>
    public const string RememberedIdentityCookie = "odin_oidc_identity";

    private static readonly CookieOptions RememberedIdentityAttributes = new()
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Lax,
        Path = "/login",
        MaxAge = TimeSpan.FromDays(365),
    };

    public string LoginChallenge { get; private set; } = "";
    public RelyingParty RelyingParty { get; private set; } = new(null, null);
    public string Identity { get; private set; } = "";
    public string? Problem { get; private set; }

    public async Task<IActionResult> OnGetAsync([FromQuery(Name = "login_challenge")] string? loginChallenge, CancellationToken ct)
    {
        var challenge = SignInStoppedException.Required(loginChallenge, "login_challenge");
        var request = await hydra.GetLoginRequestAsync(challenge, ct);
        if (request.Skip && !string.IsNullOrEmpty(request.Subject))
        {
            // Hydra remembers this browser's session; the identity was proven then.
            return Redirect(await hydra.AcceptLoginAsync(challenge, new HydraAcceptLogin { Subject = request.Subject }, ct));
        }

        var remembered = Request.Cookies.TryGetValue(RememberedIdentityCookie, out var value) ? value : "";
        Show(challenge, request, request.OidcContext?.LoginHint is { Length: > 0 } hint ? hint : remembered);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(
        [FromForm(Name = "login_challenge")] string? loginChallenge,
        [FromForm(Name = "identity")] string? identity,
        [FromForm(Name = "remember")] bool remember,
        CancellationToken ct)
    {
        var challenge = SignInStoppedException.Required(loginChallenge, "login_challenge");
        var typed = identity?.Trim() ?? "";
        var domain = typed.ToLowerInvariant();
        if (!AsciiDomainNameValidator.TryValidateDomain(domain))
        {
            Show(challenge, await hydra.GetLoginRequestAsync(challenge, ct), typed);
            Problem = $"'{typed}' is not a domain name. A Homebase identity looks like frodo.dotyou.cloud.";
            return Page();
        }

        Response.Cookies.Append(RememberedIdentityCookie, domain, RememberedIdentityAttributes);

        // YouAuth [010] and [030]
        var (authorizeUrl, state, privateKey) = youAuth.Begin(domain);
        cookie.Write(Response, new LoginFlowState(challenge, domain, state, privateKey, remember));

        logger.LogInformation("Sending the browser to its identity for a Hydra challenge");
        logger.LogDebug("Sending the browser to {identity} for Hydra challenge {challenge}", domain, challenge);
        return Redirect(authorizeUrl.ToString());
    }

    private void Show(string loginChallenge, HydraLoginRequest request, string identity)
    {
        Response.Headers.ContentSecurityPolicy = SecurityHeaders.LoginContentSecurityPolicy;
        LoginChallenge = loginChallenge;
        RelyingParty = RelyingParty.From(request.Client, request.RequestUrl);
        Identity = identity;
    }
}
