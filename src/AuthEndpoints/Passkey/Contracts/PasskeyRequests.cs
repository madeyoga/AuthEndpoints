namespace AuthEndpoints.Passkey;

public record PasskeyVerifyAndStoreRequest(string CredentialJson, string? Name = null);

public record PasskeyRenameRequest(string Id, string NewName);

public record PasskeyRegisterOptionsRequest(string Email);

public record PasskeyRequestOptionsRequest(string? Email = null);

public record PasskeyRegisterRequest(string Email, string CredentialJson);

/// <summary>
/// Body of passkey <c>POST /login</c>. Send <see cref="CredentialJson"/> (the assertion), or, after
/// <c>401 RequiresTwoFactor</c>, <see cref="TwoFactorTicket"/> with <see cref="TwoFactorCode"/> or
/// <see cref="TwoFactorRecoveryCode"/>.
/// </summary>
public record PasskeyLoginRequest(string? CredentialJson)
{
    /// <summary>The <c>twoFactorTicket</c> from a <c>401 RequiresTwoFactor</c> passkey sign-in.</summary>
    public string? TwoFactorTicket { get; init; }

    /// <summary>The authenticator code, sent with <see cref="TwoFactorTicket"/>.</summary>
    public string? TwoFactorCode { get; init; }

    /// <summary>A recovery code, sent with <see cref="TwoFactorTicket"/> instead of <see cref="TwoFactorCode"/>.</summary>
    public string? TwoFactorRecoveryCode { get; init; }
}
