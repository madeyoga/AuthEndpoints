namespace AuthEndpoints.EmailCode;

/// <summary>
/// Why an email code was sent. Use it to choose the message template.
/// </summary>
public enum EmailCodePurpose
{
    /// <summary>
    /// Signs in to an existing account.
    /// </summary>
    SignIn = 0,
    /// <summary>
    /// Sent to an address with no account when <see cref="EmailCodeOptions.AllowSignUp"/> is on.
    /// Verifying the code creates the account.
    /// </summary>
    SignUp = 1,
    /// <summary>
    /// Confirms the identity of a user who is already signed in.
    /// </summary>
    ReAuth = 2
}

/// <summary>
/// The code and delivery details passed to <see cref="IEmailCodeSender{TUser}"/>.
/// </summary>
public sealed class EmailCodeMessage<TUser>
    where TUser : class
{
    /// <summary>
    /// Recipient address. The account's stored email, or the submitted address for <see cref="EmailCodePurpose.SignUp"/>.
    /// </summary>
    public required string Email { get; init; }

    /// <summary>
    /// The account the code is for. Null for <see cref="EmailCodePurpose.SignUp"/>, because no account exists yet.
    /// </summary>
    public TUser? User { get; init; }

    /// <summary>
    /// The one-time code to send. Treat it as a secret and do not log it.
    /// </summary>
    public required string Code { get; init; }

    /// <summary>
    /// Magic link that can be used instead of <see cref="Code"/>.
    /// Null when magic links are disabled, and always null for <see cref="EmailCodePurpose.ReAuth"/>.
    /// </summary>
    public string? LinkUrl { get; init; }

    /// <summary>
    /// UTC time when the code and link expire: the time of issue plus <see cref="Lifetime"/>.
    /// </summary>
    public required DateTimeOffset ExpiresAt { get; init; }

    /// <summary>
    /// How long the code is valid from the time of issue.
    /// Set by <see cref="EmailCodeOptions.CodeLifetime"/>, or <see cref="EmailCodeReAuthOptions.CodeLifetime"/> for <see cref="EmailCodePurpose.ReAuth"/>.
    /// </summary>
    public required TimeSpan Lifetime { get; init; }

    /// <summary>
    /// Whether the code is for sign-in, sign-up, or step-up.
    /// </summary>
    public required EmailCodePurpose Purpose { get; init; }
}

/// <summary>
/// <see cref="EmailCodeMessage{TUser}.Code"/> and <see cref="EmailCodeMessage{TUser}.LinkUrl"/>
/// are raw, not HTML-encoded. Encode them when the template is HTML.
/// Queue the message and return. The send endpoint awaits
/// <see cref="SendSignInCodeAsync"/>, so a sender that waits on SMTP or HTTP
/// makes known addresses slower than unknown ones.
/// <see cref="EmailCodePurpose.ReAuth"/> is a step-up code ("confirm it's you"), not a sign-in.
/// Its <see cref="EmailCodeMessage{TUser}.LinkUrl"/> is null.
/// </summary>
public interface IEmailCodeSender<TUser>
    where TUser : class
{
    /// <summary>
    /// Sends or queues the message for every <see cref="EmailCodePurpose"/>, not only sign-in.
    /// Exceptions are logged and not returned to the client.
    /// </summary>
    Task SendSignInCodeAsync(EmailCodeMessage<TUser> message, CancellationToken cancellationToken = default);
}
