using System.Diagnostics.CodeAnalysis;
using AuthEndpoints.SignIn;
using Microsoft.AspNetCore.Identity;

namespace AuthEndpoints.Jwt;

// The constructor annotation keeps the throwaway user PasswordHashTiming creates for unknown emails.
/// <summary>
/// Verifies email or username and password with lockout and confirmed-account checks.
/// </summary>
public class DefaultAuthenticator<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicParameterlessConstructor)] TUser> : IAuthenticator<TUser>
    where TUser : class
{
    private readonly UserManager<TUser> _userManager;
    private readonly SignInManager<TUser> _signInManager;

    public DefaultAuthenticator(UserManager<TUser> userManager, SignInManager<TUser> signInManager)
    {
        _userManager = userManager;
        _signInManager = signInManager;
    }

    /// <summary>
    /// Failed results use a generic invalid-credentials error.
    /// An unknown user runs a password-hash verify so that path matches a wrong password.
    /// </summary>
    public async Task<AuthenticationResult<TUser>> AuthenticateAsync(string username, string password)
    {
        var invalid = AuthenticationResult<TUser>.Failed(new AuthenticationError
        {
            Code = "invalid_credentials",
            Description = "Invalid credentials.",
        });

        var user = await _userManager.FindByEmailAsync(username)
            ?? await _userManager.FindByNameAsync(username);

        if (user == null)
        {
            PasswordHashTiming<TUser>.VerifyUnknownUser(_userManager.PasswordHasher, password);
            return invalid;
        }

        var result = await _signInManager.CheckPasswordSignInAsync(user, password, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            if (result.IsLockedOut || result.IsNotAllowed)
            {
                // These results return before the hasher runs. Pay the same cost as a wrong password.
                PasswordHashTiming<TUser>.VerifyUnknownUser(_userManager.PasswordHasher, password);
            }

            return invalid;
        }

        return AuthenticationResult<TUser>.Success(user);
    }
}
