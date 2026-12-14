using System;

namespace ExposureReview
{
    public class DelegatingRecord : CredentialRecord
    {
        public override string ToString()
        {
            return base.ToString();
        }
    }

    public class IncorporatingRecord : CredentialRecord
    {
        public override string ToString()
        {
            var text = base.ToString();
            return $"Record: {text}";
        }
    }

    public class TransitiveDelegatingRecord : DelegatingRecord
    {
        public override string ToString()
        {
            return "Record: " + base.ToString();
        }
    }

    public class IndirectDelegatingRecord : CredentialRecord
    {
        private string BaseText() { return base.ToString(); }
        private string ForwardText() { return BaseText(); }

        public override string ToString()
        {
            return ForwardText();
        }
    }

    public class RecursiveDelegatingRecord : CredentialRecord
    {
        private string BaseText(int depth)
        {
            if (depth > 0)
                return BaseText(depth - 1);
            return base.ToString();
        }

        public override string ToString()
        {
            return BaseText(2);
        }
    }

    public class MaskedDelegatingRecord : CredentialRecord
    {
        private static string Mask(string text) { return "[redacted]"; }

        public override string ToString()
        {
            return Mask(base.ToString());
        }
    }

    public class IndirectRedactedRecord : CredentialRecord
    {
        private static string Redact(string text) { return "[redacted]"; }
        private string BaseText() { return Redact(base.ToString()); }

        public override string ToString()
        {
            return BaseText();
        }
    }

    public class DiscardedBaseTextRecord : CredentialRecord
    {
        public override string ToString()
        {
            var ignored = base.ToString();
            return "[redacted]";
        }
    }

    public class DelegatingRecordLogging
    {
        public void Log(DelegatingRecord direct, IncorporatingRecord incorporating,
            TransitiveDelegatingRecord transitive, IndirectDelegatingRecord indirect,
            RecursiveDelegatingRecord recursive, MaskedDelegatingRecord masked,
            IndirectRedactedRecord redacted, DiscardedBaseTextRecord discarded)
        {
            // BAD: delegation preserves the unsafe representation, including through helpers.
            Console.WriteLine(direct); // $ Alert
            Console.WriteLine(incorporating); // $ Alert
            Console.WriteLine(transitive); // $ Alert
            Console.WriteLine(indirect); // $ Alert
            Console.WriteLine(recursive); // $ Alert
            Console.WriteLine(direct.ToString()); // $ Alert
            Console.WriteLine(incorporating.ToString()); // $ Alert
            Console.WriteLine(transitive.ToString()); // $ Alert
            Console.WriteLine(indirect.ToString()); // $ Alert
            Console.WriteLine(recursive.ToString()); // $ Alert
            // GOOD: the base representation is protected or does not reach the return value.
            Console.WriteLine(masked);
            Console.WriteLine(masked.ToString());
            Console.WriteLine(redacted);
            Console.WriteLine(redacted.ToString());
            Console.WriteLine(discarded);
            Console.WriteLine(discarded.ToString());
        }
    }
}
