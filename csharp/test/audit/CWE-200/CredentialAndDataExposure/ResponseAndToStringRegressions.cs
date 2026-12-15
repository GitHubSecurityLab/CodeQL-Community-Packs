using System;
using System.Web.WebPages;

namespace ExposureReview
{
    public class LegacyResponseView : WebPageExecutingBase
    {
        public override void Execute()
        {
            // BAD: credential literals and interpolated credentials in response comments.
            Write("<!-- pwd = test-value -->"); // $ Alert
            WriteLiteral("<!-- pwd = test-value -->"); // $ Alert
        }

        public void CredentialComments(string password)
        {
            // BAD: credential expressions in response comments.
            Write($"<!-- credential: {password} -->"); // $ Alert
            WriteLiteral($"<!-- credential: {password} -->"); // $ Alert
            Write("<!-- password is redacted -->"); // GOOD
            WriteLiteral("<!-- password is redacted -->"); // GOOD
        }

        public void InsecureForm()
        {
            // BAD: credentials submitted over HTTP.
            Write("<form action='http://example.com/login' method='post'><input type='password' name='password'></form>"); // $ Alert
        }

        public void SecureForm()
        {
            WriteLiteral("<form action='https://example.com/login' method='post'><input type='password' name='password'></form>"); // GOOD
        }

        public void InsecureLiteralForm()
        {
            // BAD: credentials submitted over HTTP.
            WriteLiteral("<form action='http://example.com/login' method='post'><input type='password' name='password'></form>"); // $ Alert
        }

        public void SecureWriteForm()
        {
            Write("<form action='https://example.com/login' method='post'><input type='password' name='password'></form>"); // GOOD
        }

        public void NotAResponse(LocalWriter writer, string password)
        {
            writer.Write($"<!-- credential: {password} -->"); // GOOD: unrelated same-named API.
            writer.WriteLiteral("<!-- pwd = test-value -->"); // GOOD
        }
    }

    public class LocalWriter
    {
        public void Write(object value) { }
        public void WriteLiteral(object value) { }
    }

    public class CredentialRecord
    {
        public string Password { get; set; }

        public override string ToString()
        {
            return $"Password: {Password}";
        }
    }

    public class InheritedCredentialRecord : CredentialRecord { }

    public class UnsafeCredentialRecord : CredentialRecord
    {
        public override string ToString()
        {
            return $"Derived password: {Password}";
        }
    }

    public class RedactedCredentialRecord : CredentialRecord
    {
        public override string ToString()
        {
            return "Password: [redacted]";
        }
    }

    public class InheritedRedactedRecord : RedactedCredentialRecord { }

    public class HiddenToStringRecord : CredentialRecord
    {
        public new string ToString()
        {
            return "Password: [redacted]";
        }
    }

    public class InheritedHiddenToStringRecord : HiddenToStringRecord { }

    public class RedactedBaseRecord : CredentialRecord
    {
        public override string ToString()
        {
            return "Password: [redacted]";
        }
    }

    public class HiddenCredentialToStringRecord : RedactedBaseRecord
    {
        public new string ToString()
        {
            return $"Password: {Password}";
        }
    }

    public class DerivedRecordLogging
    {
        public void Log(InheritedCredentialRecord inherited, UnsafeCredentialRecord unsafeRecord,
            RedactedCredentialRecord redacted, InheritedRedactedRecord inheritedRedacted)
        {
            // BAD: inherited and overridden unsafe representations.
            Console.WriteLine(inherited); // $ Alert
            Console.WriteLine($"{inherited}"); // $ Alert
            Console.WriteLine("Record: " + inherited); // $ Alert
            Console.WriteLine(inherited.ToString()); // $ Alert
            Console.WriteLine(unsafeRecord); // $ Alert
            Console.WriteLine($"{unsafeRecord}"); // $ Alert
            Console.WriteLine("Record: " + unsafeRecord); // $ Alert
            Console.WriteLine(unsafeRecord.ToString()); // $ Alert
            Console.WriteLine(redacted); // GOOD
            Console.WriteLine($"{redacted}"); // GOOD
            Console.WriteLine("Record: " + redacted); // GOOD
            Console.WriteLine(redacted.ToString()); // GOOD
            Console.WriteLine(inheritedRedacted); // GOOD
            Console.WriteLine($"{inheritedRedacted}"); // GOOD
            Console.WriteLine("Record: " + inheritedRedacted); // GOOD
            Console.WriteLine(inheritedRedacted.ToString()); // GOOD
        }

        public void LogHidden(HiddenToStringRecord hidden, InheritedHiddenToStringRecord inheritedHidden)
        {
            // BAD: object-based sinks still dispatch to the unsafe virtual base method.
            Console.WriteLine(hidden); // $ Alert
            Console.WriteLine(inheritedHidden); // $ Alert
            log4net.LogManager.GetLogger(typeof(DerivedRecordLogging)).Info(hidden); // $ Alert
            // GOOD: an explicit call resolves to the redacted hiding method.
            Console.WriteLine(hidden.ToString());
            Console.WriteLine(inheritedHidden.ToString());
            Console.WriteLine($"{hidden}"); // $ Alert
            Console.WriteLine("Record: " + hidden); // $ Alert
            Console.WriteLine($"{inheritedHidden}"); // $ Alert
            Console.WriteLine("Record: " + inheritedHidden); // $ Alert
        }

        public void LogHiddenCredential(HiddenCredentialToStringRecord hiddenCredential)
        {
            Console.WriteLine(hiddenCredential);
            Console.WriteLine($"{hiddenCredential}");
            Console.WriteLine("Record: " + hiddenCredential);
            Console.WriteLine(hiddenCredential.ToString()); // $ Alert
        }
    }
}
