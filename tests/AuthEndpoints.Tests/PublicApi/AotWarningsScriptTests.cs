using System.Diagnostics;

namespace AuthEndpoints.Tests.PublicApi;

/// <summary>
/// .github/scripts/check-aot-warnings.sh reads the Native AOT sample's publish log in CI (#409). It must fail on a trim
/// or AOT warning from AuthEndpoints code, in either form the publish prints, and pass when every warning is upstream.
/// </summary>
public class AotWarningsScriptTests
{
    private static readonly string Repo = FindRepoRoot();

    private const string Project = " [/repo/tests/AuthEndpoints.AotSample/AuthEndpoints.AotSample.csproj]";

    // ILC, with the source location and the member the warning is in.
    private const string OursFromIlc =
        "/repo/src/AuthEndpoints.OpenIddict/OAuthSignInMethods.cs(189): AOT analysis warning IL3050: "
        + "AuthEndpoints.OpenIddict.OAuthSignInMethodRegistration`1.Activate(IServiceProvider,Type): Using member 'System.Type.MakeGenericType(Type[])'.";

    // ILC, for compiler-generated code with no source location.
    private const string OursWithoutLocation =
        "ILC : Trim analysis warning IL2026: AuthEndpoints.Identity.Foo.<>c.<Map>b__0_0(): Using member 'X'.";

    // The trim analyzer while the referenced project builds.
    private const string OursFromAnalyzer =
        "/repo/src/AuthEndpoints/AuthEndpointsJson.cs(37,13): warning IL2057: Unrecognized value passed to the parameter 'typeName'.";

    private const string UpstreamEfCore =
        "ILC : Trim analysis warning IL2026: Microsoft.EntityFrameworkCore.DbContext.Set<TEntity>(): Using member 'X'.";

    private const string UpstreamOpenIddict =
        "ILC : Trim analysis warning IL2026: OpenIddict.EntityFrameworkCore.OpenIddictEntityFrameworkCoreApplicationStore`4.DeleteAsync(): Using member 'X'.";

    // The sample's own folder is named AuthEndpoints.AotSample but is not under src/.
    private const string SampleCode =
        "/repo/tests/AuthEndpoints.AotSample/Program.cs(10,5): warning IL2026: Using member 'X'.";

    [Theory]
    [InlineData(OursFromIlc)]
    [InlineData(OursWithoutLocation)]
    [InlineData(OursFromAnalyzer)]
    public void A_warning_from_AuthEndpoints_code_fails(string warning)
    {
        var result = Run(UpstreamEfCore + Project, warning + Project, "Build succeeded.");

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("1 from AuthEndpoints, 1 upstream", result.Output);
        Assert.Contains("::error::" + warning, result.Output);
        Assert.Contains("1 trim or AOT warning(s) from AuthEndpoints code", result.Error);
    }

    [Fact]
    public void Upstream_warnings_are_listed_by_origin_and_pass()
    {
        var result = Run(UpstreamEfCore + Project, UpstreamEfCore + Project, UpstreamOpenIddict + Project, SampleCode + Project);

        Assert.True(result.ExitCode == 0, result.Error);
        Assert.Contains("0 from AuthEndpoints, 3 upstream", result.Output);
        Assert.Contains("Microsoft.EntityFrameworkCore IL2026", result.Output);
        Assert.Contains("OpenIddict.EntityFrameworkCore IL2026", result.Output);
        Assert.Contains("(analyzer) IL2026", result.Output);
        Assert.DoesNotContain("::error::", result.Output);
    }

    [Fact]
    public void A_log_without_warnings_passes()
    {
        var result = Run("Build succeeded.", "    0 Warning(s)");

        Assert.True(result.ExitCode == 0, result.Error);
        Assert.Contains("0 from AuthEndpoints, 0 upstream", result.Output);
    }

    [Fact]
    public void A_missing_log_fails()
    {
        var result = Execute(Path.Combine(Path.GetTempPath(), "no-such-publish-" + Guid.NewGuid().ToString("N") + ".log"));

        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("publish log not found", result.Error);
    }

    private static (int ExitCode, string Output, string Error) Run(params string[] lines)
    {
        var log = Path.Combine(Path.GetTempPath(), "aot-publish-" + Guid.NewGuid().ToString("N") + ".log");
        File.WriteAllLines(log, lines);
        try
        {
            return Execute(log);
        }
        finally
        {
            File.Delete(log);
        }
    }

    private static (int ExitCode, string Output, string Error) Execute(string log)
    {
        var start = new ProcessStartInfo
        {
            FileName = "bash",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = Repo,
        };
        start.ArgumentList.Add(Path.Combine(".github", "scripts", "check-aot-warnings.sh"));
        start.ArgumentList.Add(log);

        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        return (process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "AuthEndpoints.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not find AuthEndpoints.sln.");
    }
}
