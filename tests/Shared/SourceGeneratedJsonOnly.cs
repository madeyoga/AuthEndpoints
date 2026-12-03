using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;

[assembly: HostingStartup(typeof(AuthEndpoints.Tests.Shared.SourceGeneratedJsonOnly))]

namespace AuthEndpoints.Tests.Shared;

/// <summary>
/// Serializes like a Native AOT app: the HTTP JSON options keep only the source-generated resolvers, so a type no
/// context covers fails instead of falling back to reflection. Loaded into every test host when
/// <c>ASPNETCORE_HOSTINGSTARTUPASSEMBLIES</c> names this test assembly; inert otherwise. <c>AE_JSON_MISSING_LOG</c>,
/// when set, receives one line per type that had no metadata.
/// </summary>
public sealed class SourceGeneratedJsonOnly : IHostingStartup
{
    public void Configure(IWebHostBuilder builder)
    {
        builder.ConfigureServices(services =>
        {
            services.PostConfigure<JsonOptions>(options =>
            {
                var chain = options.SerializerOptions.TypeInfoResolverChain;
                for (var i = chain.Count - 1; i >= 0; i--)
                {
                    if (chain[i] is DefaultJsonTypeInfoResolver)
                    {
                        chain.RemoveAt(i);
                    }
                }

                // The tests' own endpoints and fakes still serialize with reflection. A type is the test's when it, or
                // any type argument or element type in it, is declared in a test assembly.
                chain.Add(new TestTypesOnly());
            });
            services.AddTransient<IStartupFilter, RecordMissingMetadata>();
        });
    }

    private sealed class TestTypesOnly : IJsonTypeInfoResolver
    {
        private readonly DefaultJsonTypeInfoResolver _reflection = new();

        public JsonTypeInfo? GetTypeInfo(Type type, JsonSerializerOptions options)
            => FromTests(type) ? _reflection.GetTypeInfo(type, options) : null;

        private static bool FromTests(Type type)
        {
            if (type.IsArray)
            {
                // Array properties of the tests' own records, such as string[][]. A bare primitive is not allowed, so a
                // library body that needs one still fails.
                var element = type.GetElementType()!;
                return element.IsPrimitive || element == typeof(string) || FromTests(element);
            }

            // Enums too, such as a library enum on a test record (the mailbox's EmailCodePurpose?). A library body never
            // is a bare enum: its context generates enums through the types that hold them.
            return (type.Assembly.GetName().Name ?? "").EndsWith(".Tests", StringComparison.Ordinal)
                || type.IsEnum
                || (type.IsGenericType && type.GetGenericArguments().Any(FromTests));
        }
    }

    private sealed class RecordMissingMetadata : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, inner) =>
            {
                try
                {
                    await inner(context);
                }
                catch (Exception ex) when (Missing(ex) is { } message)
                {
                    Record($"{context.Request.Method} {context.Request.Path}: {message}");
                    throw;
                }
            });
            next(app);
        };
    }

    private static string? Missing(Exception? ex)
    {
        for (; ex is not null; ex = ex.InnerException)
        {
            if (ex is NotSupportedException or InvalidOperationException && ex.Message.Contains("JsonTypeInfo", StringComparison.Ordinal))
            {
                return ex.Message.Split('\n')[0];
            }
        }

        return null;
    }

    private static readonly object Gate = new();

    private static void Record(string line)
    {
        if (Environment.GetEnvironmentVariable("AE_JSON_MISSING_LOG") is { Length: > 0 } path)
        {
            lock (Gate)
            {
                File.AppendAllText(path, line + Environment.NewLine);
            }
        }
    }
}
