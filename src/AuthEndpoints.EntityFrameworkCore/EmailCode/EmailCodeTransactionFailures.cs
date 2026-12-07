using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace AuthEndpoints.EmailCode;

internal static class EmailCodeTransactionFailures
{
    public static bool IsDeadlockOrSerializationFailure(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (IsProviderFailure(current))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsProviderFailure(Exception exception)
    {
        Type type = exception.GetType();
        string name = type.Name;

        // 1205 is SQL Server deadlock and MySQL lock-wait timeout. 1213 is MySQL deadlock.
        // MySqlException's name contains "SqlException".
        if (name.Contains("SqlException", StringComparison.Ordinal)
            && (PropertyEquals(exception, "Number", 1205) || PropertyEquals(exception, "Number", 1213)))
        {
            return true;
        }

        // SQLITE_BUSY is 5. SQLITE_LOCKED is 6.
        if (name.Contains("Sqlite", StringComparison.Ordinal)
            && (PropertyEquals(exception, "SqliteErrorCode", 5) || PropertyEquals(exception, "SqliteErrorCode", 6)))
        {
            return true;
        }

        // 40001 is serialization_failure. 40P01 is deadlock_detected. SqlState is a DbException member, so no reflection.
        return name.Contains("Postgres", StringComparison.Ordinal)
            && exception is DbException { SqlState: "40001" or "40P01" };
    }

    // SqlException.Number, MySqlException.Number and SqliteException.SqliteErrorCode are not on DbException, and this
    // package does not reference the providers, so they are read by name.
    [UnconditionalSuppressMessage(
        "Trimming",
        "IL2075",
        Justification = "If trimming removed the provider's property, the lookup finds nothing and the failure is not treated as a conflict: the write is not retried and the original exception surfaces, as for any other provider.")]
    private static bool PropertyEquals<T>(Exception exception, string name, T expected)
        where T : notnull
    {
        PropertyInfo? property = exception.GetType().GetProperty(name);
        return property?.GetValue(exception) is T value && value.Equals(expected);
    }
}
