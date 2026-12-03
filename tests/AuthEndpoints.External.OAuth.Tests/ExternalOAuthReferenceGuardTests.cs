using System.Diagnostics;

namespace AuthEndpoints.External.OAuth.Tests;

/// <summary>
/// AuthEndpoints.External.OAuth is not published for 5.0, so the core's buildTransitive targets fail any reference to
/// it, direct or through the restore assets, with AE4000.
/// </summary>
public class ExternalOAuthReferenceGuardTests
{
    private const string Target = "AuthEndpointsRejectExternalOAuth";

    [Theory]
    [InlineData("3.0.0-preview.5")]
    [InlineData("4.0.0")]
    [InlineData("4.0.1")]
    [InlineData("[4.0.0, 5.0.0)")]
    public void AE4000_rejects_a_reference_to_any_version(string version)
    {
        var project = WriteProject(
            """
            <Project>
              <Import Project="$(Targets)" />
              <ItemGroup>
                <PackageReference Include="AuthEndpoints.External.OAuth" Version="$(ExternalVersion)" />
              </ItemGroup>
            </Project>
            """,
            ("Targets", TargetsPath()),
            ("ExternalVersion", version));

        var result = RunMsBuild(project, Target);
        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("AE4000", result.Text, StringComparison.Ordinal);
        Assert.Contains(version, result.Text, StringComparison.Ordinal);
        Assert.Contains("Remove the package reference", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AE4000_rejects_a_centrally_versioned_reference()
    {
        var project = WriteProject(
            """
            <Project>
              <Import Project="$(Targets)" />
              <ItemGroup>
                <PackageReference Include="AuthEndpoints.External.OAuth" />
              </ItemGroup>
            </Project>
            """,
            ("Targets", TargetsPath()));

        var result = RunMsBuild(project, Target);
        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("AE4000", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AE4000_reads_a_transitive_reference_from_project_assets()
    {
        var assets = Path.Combine(Path.GetTempPath(), $"ae-assets-{Guid.NewGuid():N}.json");
        File.WriteAllText(assets, """
            { "libraries": { "AuthEndpoints.External.OAuth/4.0.1": {} } }
            """);
        var project = WriteProject(
            """
            <Project>
              <Import Project="$(Targets)" />
            </Project>
            """,
            ("Targets", TargetsPath()),
            ("ProjectAssetsFile", assets));

        var result = RunMsBuild(project, Target);
        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("AE4000", result.Text, StringComparison.Ordinal);
        Assert.Contains("4.0.1", result.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AE4000_allows_projects_without_the_package()
    {
        var assets = Path.Combine(Path.GetTempPath(), $"ae-assets-{Guid.NewGuid():N}.json");
        File.WriteAllText(assets, """
            { "libraries": { "AuthEndpoints.OAuth.GitHub/5.0.0": {} } }
            """);
        var project = WriteProject(
            """
            <Project>
              <Import Project="$(Targets)" />
              <ItemGroup>
                <PackageReference Include="AuthEndpoints.OAuth.GitHub" Version="5.0.0" />
                <PackageVersion Include="AuthEndpoints.External.OAuth" Version="4.0.1" />
              </ItemGroup>
            </Project>
            """,
            ("Targets", TargetsPath()),
            ("ProjectAssetsFile", assets));

        var result = RunMsBuild(project, Target);
        Assert.Equal(0, result.ExitCode);
        Assert.DoesNotContain("AE4000", result.Text, StringComparison.Ordinal);
    }

    private static string TargetsPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var core = Path.Combine(dir.FullName, "src", "AuthEndpoints", "buildTransitive", "AuthEndpoints.targets");
            if (File.Exists(core))
            {
                return core;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not find AuthEndpoints.targets.");
    }

    private static string WriteProject(string xml, params (string Name, string Value)[] properties)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"ae-msbuild-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "guard.proj");
        File.WriteAllText(path, xml);
        File.WriteAllText(
            Path.Combine(dir, "Directory.Build.rsp"),
            string.Join(Environment.NewLine, properties.Select(property => $"-p:{property.Name}={property.Value}")));
        return path;
    }

    private static (int ExitCode, string Text) RunMsBuild(string project, string target)
    {
        var start = new ProcessStartInfo
        {
            FileName = "dotnet",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.ArgumentList.Add("msbuild");
        start.ArgumentList.Add(project);
        start.ArgumentList.Add($"-t:{target}");
        start.ArgumentList.Add("-nologo");
        start.ArgumentList.Add("-v:m");
        var rsp = Path.Combine(Path.GetDirectoryName(project)!, "Directory.Build.rsp");
        foreach (var line in File.ReadAllLines(rsp))
        {
            start.ArgumentList.Add(line);
        }

        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        return (process.ExitCode, stdout.GetAwaiter().GetResult() + stderr.GetAwaiter().GetResult());
    }
}
