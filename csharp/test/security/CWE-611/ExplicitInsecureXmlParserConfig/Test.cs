using System;
using System.IO;
using System.Text;
using System.Xml;

public class XmlReaderCases
{
    // XML supplied by a caller-provided delegate argument.
    public static void IsParserSafe(Func<string, string> parse) { }

    public void SettingsParseWithUrlResolver()
    {
        IsParserSafe((string xml) =>
        {
            XmlReaderSettings settings = new XmlReaderSettings();
            settings.DtdProcessing = DtdProcessing.Parse;
            settings.XmlResolver = new XmlUrlResolver();
            settings.MaxCharactersFromEntities = 6000;

            using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(xml)))
            {
                XmlReader reader = XmlReader.Create(stream, settings); // BAD
                var xmlDocument = new XmlDocument();
                xmlDocument.Load(reader);
                return xmlDocument.InnerText;
            }
        });
    }

    public XmlReader SettingsObjectInitializer(TextReader input)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = new XmlUrlResolver()
        };
        return XmlReader.Create(input, settings); // BAD
    }

    private static XmlReaderSettings MakeSettings()
    {
        var s = new XmlReaderSettings();
        s.DtdProcessing = DtdProcessing.Parse;
        s.XmlResolver = new XmlUrlResolver();
        return s;
    }

    public XmlReader SettingsFromHelper(string path)
    {
        return XmlReader.Create(path, MakeSettings()); // BAD
    }

    public XmlReader SettingsParseOnly(TextReader input)
    {
        // Resolver not set: the default XmlReaderSettings resolver does not resolve external entities.
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsResolverOnly(TextReader input)
    {
        // DTDs prohibited by default.
        var settings = new XmlReaderSettings();
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsResolverAlias(TextReader input)
    {
        XmlResolver resolver = new XmlUrlResolver();
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = resolver;
        return XmlReader.Create(input, settings); // BAD
    }

    public XmlReader SettingsNullResolverAlias(TextReader input)
    {
        XmlResolver resolver = null;
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = resolver;
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsSecureResolverAlias(TextReader input)
    {
        XmlResolver resolver = new XmlSecureResolver(new XmlUrlResolver(), "https://example.com/");
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = resolver;
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsResolverReset(TextReader input)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = new XmlUrlResolver();
        settings.XmlResolver = null;
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsDtdOverwrite(TextReader input)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Prohibit;
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(input, settings); // BAD
    }

    public XmlReader SettingsDtdAliasOverwrite(TextReader input)
    {
        var settings = new XmlReaderSettings();
        settings.ProhibitDtd = true;
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(input, settings); // BAD
    }

    public XmlReader WrapExistingReader(XmlReader input)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsIgnore(TextReader input)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Ignore;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsProhibit(TextReader input)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Prohibit;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader SettingsNullResolver(TextReader input)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = null;
        return XmlReader.Create(input, settings); // GOOD
    }

    public XmlReader DefaultSettings(TextReader input)
    {
        return XmlReader.Create(input); // GOOD
    }
}

public class XmlTextReaderCases
{
    public string ParseWithUrlResolver(string xml)
    {
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // BAD
        reader.DtdProcessing = DtdProcessing.Parse;
        reader.XmlResolver = new XmlUrlResolver();
        reader.Read();
        return reader.Name;
    }

    public string ParseWithoutResolver()
    {
        // Constant XML, DTD parsing on, resolver never set: external entities are not resolved.
        string xml = "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\" >]><foo>&xxe;</foo>";
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // GOOD
        reader.DtdProcessing = DtdProcessing.Parse;
        reader.Read();
        return reader.Name;
    }

    public string DefaultDtdWithUrlResolver(string xml)
    {
        // XmlTextReader parses DTDs by default, so only the resolver needs to be opted in.
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // BAD
        reader.XmlResolver = new XmlUrlResolver();
        reader.Read();
        return reader.Name;
    }

    public string ProhibitWithUrlResolver(string xml)
    {
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // GOOD
        reader.DtdProcessing = DtdProcessing.Prohibit;
        reader.XmlResolver = new XmlUrlResolver();
        reader.Read();
        return reader.Name;
    }

    public string ProhibitDtdWithUrlResolver(string xml)
    {
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // GOOD
        reader.ProhibitDtd = true;
        reader.XmlResolver = new XmlUrlResolver();
        reader.Read();
        return reader.Name;
    }

    public string ProhibitDtdAliasOverwrittenWithParse(string xml)
    {
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // BAD
        reader.ProhibitDtd = true;
        reader.DtdProcessing = DtdProcessing.Parse;
        reader.XmlResolver = new XmlUrlResolver();
        reader.Read();
        return reader.Name;
    }

    public string ParseWithNullResolver(string xml)
    {
        XmlTextReader reader = new XmlTextReader(new StringReader(xml)); // GOOD
        reader.DtdProcessing = DtdProcessing.Parse;
        reader.XmlResolver = null;
        reader.Read();
        return reader.Name;
    }
}

public class AdditionalCases
{
    public XmlReader SettingsProhibitNoResolver(Stream stream)
    {
        // DTDs stay prohibited and no resolver is assigned.
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Prohibit;
        return XmlReader.Create(stream, settings); // GOOD
    }

    public class RegressionCases
    {
        public void ResolverOrigins(Stream input, bool choice)
        {
            XmlResolver none = null;
            XmlResolver noneAlias = (XmlResolver)none;
            XmlResolver secure = new XmlSecureResolver(new XmlUrlResolver(), "https://example.com/");
            XmlResolver secureAlias = (XmlResolver)secure;
            XmlResolver unsafeResolver = new XmlUrlResolver();
            XmlResolver unsafeAlias = (XmlResolver)unsafeResolver;
            XmlResolver mixed = choice ? noneAlias : unsafeAlias;
            XmlResolver safeMixed = choice ? noneAlias : secureAlias;

            var s1 = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = noneAlias };
            XmlReader.Create(input, s1); // GOOD
            var s2 = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = secureAlias };
            XmlReader.Create(input, s2); // GOOD
            var s3 = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = unsafeAlias };
            XmlReader.Create(input, s3); // BAD
            var s4 = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = mixed };
            XmlReader.Create(input, s4); // BAD
            var s5 = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = safeMixed };
            XmlReader.Create(input, s5); // GOOD
        }

        public void DtdAliases(Stream input, bool choice, DtdProcessing unknown)
        {
            DtdProcessing parse = DtdProcessing.Parse;
            DtdProcessing prohibit = DtdProcessing.Prohibit;
            DtdProcessing ignore = DtdProcessing.Ignore;
            DtdProcessing mixed = choice ? prohibit : parse;
            bool disabled = true;
            bool enabled = false;
            bool mixedBool = choice ? disabled : enabled;
            var s1 = new XmlReaderSettings { DtdProcessing = parse, XmlResolver = new XmlUrlResolver() };
            XmlReader.Create(input, s1); // BAD
            var s2 = new XmlReaderSettings { DtdProcessing = prohibit, XmlResolver = new XmlUrlResolver() };
            XmlReader.Create(input, s2); // GOOD
            var s3 = new XmlReaderSettings { ProhibitDtd = enabled, XmlResolver = new XmlUrlResolver() };
            XmlReader.Create(input, s3); // BAD
            var s4 = new XmlReaderSettings { ProhibitDtd = disabled, XmlResolver = new XmlUrlResolver() };
            XmlReader.Create(input, s4); // GOOD
            var s5 = new XmlReaderSettings { DtdProcessing = mixed, XmlResolver = new XmlUrlResolver() };
            XmlReader.Create(input, s5); // BAD
            var s6 = new XmlReaderSettings { ProhibitDtd = mixedBool, XmlResolver = new XmlUrlResolver() };
            XmlReader.Create(input, s6); // BAD

            var r1 = new XmlTextReader(input); // GOOD
            r1.XmlResolver = new XmlUrlResolver();
            r1.DtdProcessing = ignore;
            r1.Read();
            var r2 = new XmlTextReader(input); // GOOD
            r2.XmlResolver = new XmlUrlResolver();
            r2.ProhibitDtd = disabled;
            r2.Read();
            var r3 = new XmlTextReader(input); // BAD
            r3.XmlResolver = new XmlUrlResolver();
            r3.DtdProcessing = mixed;
            r3.Read();
            var r4 = new XmlTextReader(input); // BAD
            r4.XmlResolver = new XmlUrlResolver();
            r4.ProhibitDtd = mixedBool;
            r4.Read();
            DtdProcessing mixedUnknown = choice ? prohibit : unknown;
            var r5 = new XmlTextReader(input); // BAD
            r5.XmlResolver = new XmlUrlResolver();
            r5.DtdProcessing = mixedUnknown;
            r5.Read();
        }

        public void SettingsPostUse(Stream[] inputs)
        {
            foreach (var input in inputs)
            {
                var s1 = new XmlReaderSettings();
                s1.DtdProcessing = DtdProcessing.Parse;
                s1.XmlResolver = new XmlUrlResolver();
                XmlReader.Create(input, s1); // BAD
                s1.XmlResolver = null;

                var s2 = new XmlReaderSettings();
                s2.DtdProcessing = DtdProcessing.Parse;
                s2.XmlResolver = new XmlUrlResolver();
                XmlReader.Create(input, s2); // BAD
                s2.DtdProcessing = DtdProcessing.Prohibit;

                var s3 = new XmlReaderSettings();
                s3.DtdProcessing = DtdProcessing.Parse;
                s3.XmlResolver = new XmlUrlResolver();
                s3.XmlResolver = null;
                XmlReader.Create(input, s3); // GOOD
            }
        }

        public void TextReaderPostUse(Stream[] inputs)
        {
            foreach (var input in inputs)
            {
                var r1 = new XmlTextReader(input); // BAD
                r1.XmlResolver = new XmlUrlResolver();
                r1.Read();
                r1.XmlResolver = null;
                var r2 = new XmlTextReader(input); // BAD
                r2.XmlResolver = new XmlUrlResolver();
                r2.Read();
                r2.ProhibitDtd = true;
                var r3 = new XmlTextReader(input); // GOOD
                r3.XmlResolver = new XmlUrlResolver();
                r3.ProhibitDtd = true;
                r3.Read();
            }
        }

        public void SettingsReusedInLoop(Stream[] inputs)
        {
            var settings = new XmlReaderSettings();
            settings.DtdProcessing = DtdProcessing.Parse;
            foreach (var input in inputs)
            {
                XmlReader.Create(input, settings); // BAD: later iterations reuse the resolver
                settings.XmlResolver = new XmlUrlResolver();
            }
        }
    }

    public XmlReader SettingsParseWithUrlResolverStream(Stream stream)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(stream, settings); // BAD
    }

    public XmlReader SettingsProhibitDtdFalse(Stream stream)
    {
        var settings = new XmlReaderSettings();
        settings.ProhibitDtd = false;
        settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(stream, settings); // BAD
    }

    public XmlReader SettingsParseThenProhibit(Stream stream)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;
        settings.XmlResolver = new XmlUrlResolver();
        settings.DtdProcessing = DtdProcessing.Prohibit;
        return XmlReader.Create(stream, settings); // GOOD
    }

    public XmlReader SettingsExclusiveBranches(Stream stream, bool parseDtd)
    {
        // Known limitation: DTD processing and the resolver are set on branches that exclude each other.
        var settings = new XmlReaderSettings();
        if (parseDtd)
            settings.DtdProcessing = DtdProcessing.Parse;
        else
            settings.XmlResolver = new XmlUrlResolver();
        return XmlReader.Create(stream, settings); // GOOD, but reported (known limitation)
    }

    public string TextReaderParseWithoutResolver(string xml)
    {
        // DTD parsing without a resolver: on modern .NET, XmlTextReader resolves no external entity unless a resolver
        // is assigned.
        var textReader = new XmlTextReader(new StringReader(xml)); // GOOD
        textReader.DtdProcessing = DtdProcessing.Parse;
        textReader.Read();
        return textReader.Name;
    }

    public string TextReaderIgnoreWithUrlResolver(string xml)
    {
        var textReader = new XmlTextReader(new StringReader(xml)); // GOOD
        textReader.DtdProcessing = DtdProcessing.Ignore;
        textReader.XmlResolver = new XmlUrlResolver();
        textReader.Read();
        return textReader.Name;
    }

    public void SettingsInLoop(Stream[] streams)
    {
        foreach (var stream in streams)
        {
            var settings = new XmlReaderSettings();
            settings.DtdProcessing = DtdProcessing.Parse;
            settings.XmlResolver = new XmlUrlResolver();
            XmlReader.Create(stream, settings); // BAD
        }
    }

    public void SettingsOverwriteInLoop(Stream[] streams)
    {
        foreach (var stream in streams)
        {
            var settings = new XmlReaderSettings();
            settings.DtdProcessing = DtdProcessing.Prohibit;
            settings.DtdProcessing = DtdProcessing.Parse;
            settings.XmlResolver = new XmlUrlResolver();
            XmlReader.Create(stream, settings); // BAD
        }
    }

    public void TextReaderProhibitAfterParseInLoop(string[] documents)
    {
        foreach (var xml in documents)
        {
            var textReader = new XmlTextReader(new StringReader(xml)); // GOOD
            textReader.XmlResolver = new XmlUrlResolver();
            textReader.DtdProcessing = DtdProcessing.Parse;
            textReader.DtdProcessing = DtdProcessing.Prohibit;
            textReader.Read();
        }
    }

    public class DirectResolverCasts
    {
        public void Check(Stream input)
        {
            var nullSettings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Parse,
                XmlResolver = (XmlResolver)null
            };
            XmlReader.Create(input, nullSettings); // GOOD

            var secureSettings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Parse,
                XmlResolver = (XmlResolver)new XmlSecureResolver(new XmlUrlResolver(), "https://example.com/")
            };
            XmlReader.Create(input, secureSettings); // GOOD

            var unsafeSettings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Parse,
                XmlResolver = (XmlResolver)new XmlUrlResolver()
            };
            XmlReader.Create(input, unsafeSettings); // BAD
        }
    }

    public void ObjectResolverCasts(Stream input)
    {
        object unsafeObject = new XmlUrlResolver();
        object nullObject = null;
        object secureObject = new XmlSecureResolver(new XmlUrlResolver(), "https://example.com/");
        var unsafeSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = (XmlResolver)unsafeObject };
        XmlReader.Create(input, unsafeSettings); // BAD
        var nullSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = (XmlResolver)nullObject };
        XmlReader.Create(input, nullSettings); // GOOD
        var secureSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = (XmlResolver)secureObject };
        XmlReader.Create(input, secureSettings); // GOOD
    }

    public void SequentialResolverWritesInLoop(Stream[] inputs)
    {
        var unsafeSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        var safeSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        foreach (var input in inputs)
        {
            unsafeSettings.XmlResolver = null;
            unsafeSettings.XmlResolver = new XmlUrlResolver();
            XmlReader.Create(input, unsafeSettings); // BAD
            safeSettings.XmlResolver = new XmlUrlResolver();
            safeSettings.XmlResolver = null;
            XmlReader.Create(input, safeSettings); // GOOD
        }
    }

    public void ConditionalProhibitDtd(Stream input, bool choice, bool flag)
    {
        var first = new XmlTextReader(input); // BAD
        first.XmlResolver = new XmlUrlResolver();
        first.ProhibitDtd = choice ? true : !flag;
        first.Read();
        var second = new XmlTextReader(input); // BAD
        second.XmlResolver = new XmlUrlResolver();
        second.ProhibitDtd = choice ? !flag : true;
        second.Read();
        var safeFirst = new XmlTextReader(input); // GOOD
        safeFirst.XmlResolver = new XmlUrlResolver();
        safeFirst.ProhibitDtd = choice ? true : true;
        safeFirst.Read();
        var safeSecond = new XmlTextReader(input); // GOOD
        safeSecond.XmlResolver = new XmlUrlResolver();
        safeSecond.ProhibitDtd = choice ? !false : true;
        safeSecond.Read();
    }

    public void ConditionalSecurityResets(Stream input, bool harden)
    {
        var resolverSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = new XmlUrlResolver()
        };
        if (harden)
            resolverSettings.XmlResolver = null;
        XmlReader.Create(input, resolverSettings); // BAD

        var dtdSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = new XmlUrlResolver()
        };
        if (harden)
            dtdSettings.DtdProcessing = DtdProcessing.Prohibit;
        XmlReader.Create(input, dtdSettings); // BAD

        var textReader = new XmlTextReader(input); // BAD
        textReader.XmlResolver = new XmlUrlResolver();
        if (harden)
            textReader.ProhibitDtd = true;
        textReader.Read();
    }

    public void DefaultResolvers(Stream input)
    {
        var typed = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = default(XmlResolver)
        };
        XmlReader.Create(input, typed); // GOOD
        var inferred = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Parse,
            XmlResolver = default
        };
        XmlReader.Create(input, inferred); // GOOD
        XmlResolver alias = default(XmlResolver);
        inferred.XmlResolver = alias;
        XmlReader.Create(input, inferred); // GOOD
    }

    public void ConstantProhibitDtd(Stream input)
    {
        var settings = new XmlReaderSettings
        {
            ProhibitDtd = !true,
            XmlResolver = new XmlUrlResolver()
        };
        XmlReader.Create(input, settings); // BAD

        bool disabled = !false;
        var safeSettings = new XmlReaderSettings
        {
            ProhibitDtd = disabled,
            XmlResolver = new XmlUrlResolver()
        };
        XmlReader.Create(input, safeSettings); // GOOD

        var textReader = new XmlTextReader(input); // GOOD
        textReader.XmlResolver = new XmlUrlResolver();
        textReader.ProhibitDtd = !false;
        textReader.Read();

        var unsafeReader = new XmlTextReader(input); // BAD
        unsafeReader.XmlResolver = new XmlUrlResolver();
        unsafeReader.ProhibitDtd = !true;
        unsafeReader.Read();
    }

    public void ConditionalTextReaderResets(Stream input, bool harden)
    {
        var resolverReader = new XmlTextReader(input); // BAD
        resolverReader.XmlResolver = new XmlUrlResolver();
        if (harden)
            resolverReader.XmlResolver = null;
        resolverReader.Read();

        var dtdReader = new XmlTextReader(input); // BAD
        dtdReader.XmlResolver = new XmlUrlResolver();
        dtdReader.DtdProcessing = DtdProcessing.Parse;
        if (harden)
            dtdReader.DtdProcessing = DtdProcessing.Prohibit;
        dtdReader.Read();

        var safeReader = new XmlTextReader(input); // GOOD
        safeReader.XmlResolver = new XmlUrlResolver();
        if (harden)
            safeReader.ProhibitDtd = true;
        else
            safeReader.DtdProcessing = DtdProcessing.Ignore;
        safeReader.Read();
    }

    public void DefaultDtdValues(Stream input, bool choice)
    {
        var typed = new XmlTextReader(input); // GOOD
        typed.XmlResolver = new XmlUrlResolver();
        typed.DtdProcessing = default(DtdProcessing);
        typed.Read();

        var inferred = new XmlTextReader(input); // GOOD
        inferred.XmlResolver = new XmlUrlResolver();
        inferred.DtdProcessing = default;
        inferred.Read();

        DtdProcessing alias = default(DtdProcessing);
        var aliased = new XmlTextReader(input); // GOOD
        aliased.XmlResolver = new XmlUrlResolver();
        aliased.DtdProcessing = alias;
        aliased.Read();

        var safeMixed = new XmlTextReader(input); // GOOD
        safeMixed.XmlResolver = new XmlUrlResolver();
        safeMixed.DtdProcessing = choice ? DtdProcessing.Ignore : default(DtdProcessing);
        safeMixed.Read();

        var unsafeMixed = new XmlTextReader(input); // BAD
        unsafeMixed.XmlResolver = new XmlUrlResolver();
        unsafeMixed.DtdProcessing = choice ? DtdProcessing.Parse : default(DtdProcessing);
        unsafeMixed.Read();
    }

    public void ConditionalDtdExpressions(Stream input, bool choice, bool flag)
    {
        var first = new XmlTextReader(input); // BAD
        first.XmlResolver = new XmlUrlResolver();
        first.ProhibitDtd = choice ? true : flag && choice;
        first.Read();

        var second = new XmlTextReader(input); // BAD
        second.XmlResolver = new XmlUrlResolver();
        second.ProhibitDtd = choice ? flag && choice : true;
        second.Read();

        var safe = new XmlTextReader(input); // GOOD
        safe.XmlResolver = new XmlUrlResolver();
        safe.ProhibitDtd = choice ? true : !false;
        safe.Read();
    }

    public void NullableDtdValues(Stream input, DtdProcessing? unknown, bool? unknownBool, bool choice, int numeric, object boxed, int? nullableNumeric)
    {
        DtdProcessing? safeMode = DtdProcessing.Prohibit;
        var safe = new XmlTextReader(input); // GOOD
        safe.XmlResolver = new XmlUrlResolver();
        safe.DtdProcessing = safeMode ?? DtdProcessing.Ignore;
        safe.Read();

        DtdProcessing? parseMode = DtdProcessing.Parse;
        var unsafeMode = new XmlTextReader(input); // BAD
        unsafeMode.XmlResolver = new XmlUrlResolver();
        unsafeMode.DtdProcessing = parseMode ?? DtdProcessing.Ignore;
        unsafeMode.Read();

        var unsafeFallback = new XmlTextReader(input); // BAD
        unsafeFallback.XmlResolver = new XmlUrlResolver();
        unsafeFallback.DtdProcessing = unknown ?? DtdProcessing.Parse;
        unsafeFallback.Read();

        var unknownMode = new XmlTextReader(input); // BAD
        unknownMode.XmlResolver = new XmlUrlResolver();
        unknownMode.DtdProcessing = unknown ?? DtdProcessing.Ignore;
        unknownMode.Read();

        DtdProcessing? mixed = choice ? DtdProcessing.Parse : DtdProcessing.Prohibit;
        var mixedReader = new XmlTextReader(input); // BAD
        mixedReader.XmlResolver = new XmlUrlResolver();
        mixedReader.DtdProcessing = mixed ?? DtdProcessing.Ignore;
        mixedReader.Read();

        DtdProcessing? missing = null;
        DtdProcessing? safeAlias = safeMode;
        var nestedSafe = new XmlTextReader(input); // GOOD
        nestedSafe.XmlResolver = new XmlUrlResolver();
        nestedSafe.DtdProcessing = missing ?? safeAlias ?? DtdProcessing.Ignore;
        nestedSafe.Read();

        bool? safeBool = true;
        var safeBooleanReader = new XmlTextReader(input); // GOOD
        safeBooleanReader.XmlResolver = new XmlUrlResolver();
        safeBooleanReader.ProhibitDtd = safeBool ?? true;
        safeBooleanReader.Read();

        var unknownBooleanReader = new XmlTextReader(input); // BAD
        unknownBooleanReader.XmlResolver = new XmlUrlResolver();
        unknownBooleanReader.ProhibitDtd = unknownBool ?? true;
        unknownBooleanReader.Read();

        DtdProcessing? numericMode = (DtdProcessing)2;
        var numericReader = new XmlTextReader(input); // BAD
        numericReader.XmlResolver = new XmlUrlResolver();
        numericReader.DtdProcessing = numericMode ?? DtdProcessing.Ignore;
        numericReader.Read();

        DtdProcessing? safeNumericMode = (DtdProcessing)0;
        var safeNumericReader = new XmlTextReader(input); // GOOD
        safeNumericReader.XmlResolver = new XmlUrlResolver();
        safeNumericReader.DtdProcessing = safeNumericMode ?? DtdProcessing.Ignore;
        safeNumericReader.Read();

        DtdProcessing? unknownNumericMode = (DtdProcessing)numeric;
        var unknownNumericReader = new XmlTextReader(input); // BAD
        unknownNumericReader.XmlResolver = new XmlUrlResolver();
        unknownNumericReader.DtdProcessing = unknownNumericMode ?? DtdProcessing.Ignore;
        unknownNumericReader.Read();

        var boxedReader = new XmlTextReader(input); // BAD
        boxedReader.XmlResolver = new XmlUrlResolver();
        boxedReader.ProhibitDtd = (bool?)boxed ?? true;
        boxedReader.Read();

        var nullableNumericReader = new XmlTextReader(input); // BAD
        nullableNumericReader.XmlResolver = new XmlUrlResolver();
        nullableNumericReader.DtdProcessing = (DtdProcessing?)nullableNumeric ?? DtdProcessing.Ignore;
        nullableNumericReader.Read();
    }

    public void CoalescingFallbackReachability(Stream input, bool choice, DtdProcessing? unknown)
    {
        DtdProcessing? safe = DtdProcessing.Prohibit;
        var settings = new XmlReaderSettings { XmlResolver = new XmlUrlResolver() };
        settings.DtdProcessing = safe ?? DtdProcessing.Parse;
        XmlReader.Create(input, settings); // GOOD

        var textReader = new XmlTextReader(input); // GOOD
        textReader.XmlResolver = new XmlUrlResolver();
        textReader.DtdProcessing = safe ?? DtdProcessing.Parse;
        textReader.Read();

        DtdProcessing? maybe = choice ? DtdProcessing.Prohibit : (DtdProcessing?)null;
        var maybeReader = new XmlTextReader(input); // BAD
        maybeReader.XmlResolver = new XmlUrlResolver();
        maybeReader.DtdProcessing = maybe ?? DtdProcessing.Parse;
        maybeReader.Read();

        var unknownReader = new XmlTextReader(input); // BAD
        unknownReader.XmlResolver = new XmlUrlResolver();
        unknownReader.DtdProcessing = unknown ?? DtdProcessing.Parse;
        unknownReader.Read();

        bool? safeBool = true;
        var boolReader = new XmlTextReader(input); // GOOD
        boolReader.XmlResolver = new XmlUrlResolver();
        boolReader.ProhibitDtd = safeBool ?? false;
        boolReader.Read();

        DtdProcessing? changed = DtdProcessing.Prohibit;
        if (choice) changed = null;
        var changedReader = new XmlTextReader(input); // BAD
        changedReader.XmlResolver = new XmlUrlResolver();
        changedReader.DtdProcessing = changed ?? DtdProcessing.Parse;
        changedReader.Read();

        var suppressedReader = new XmlTextReader(input); // BAD
        suppressedReader.XmlResolver = new XmlUrlResolver();
        suppressedReader.DtdProcessing = unknown! ?? DtdProcessing.Parse;
        suppressedReader.Read();

        DtdProcessing? missing = null;
        var nestedReader = new XmlTextReader(input); // GOOD
        nestedReader.XmlResolver = new XmlUrlResolver();
        nestedReader.DtdProcessing = missing ?? (safe ?? DtdProcessing.Parse);
        nestedReader.Read();

        DtdProcessing? parse = DtdProcessing.Parse;
        var parseReader = new XmlTextReader(input); // BAD
        parseReader.XmlResolver = new XmlUrlResolver();
        parseReader.DtdProcessing = parse ?? DtdProcessing.Prohibit;
        parseReader.Read();

        DtdProcessing? alias = safe;
        DtdProcessing? secondAlias = alias;
        var aliasReader = new XmlTextReader(input); // GOOD
        aliasReader.XmlResolver = new XmlUrlResolver();
        aliasReader.DtdProcessing = secondAlias ?? DtdProcessing.Parse;
        aliasReader.Read();

        DtdProcessing? maybeAlias = maybe;
        var maybeAliasReader = new XmlTextReader(input); // BAD
        maybeAliasReader.XmlResolver = new XmlUrlResolver();
        maybeAliasReader.DtdProcessing = maybeAlias ?? DtdProcessing.Parse;
        maybeAliasReader.Read();

        var failedAsReader = new XmlTextReader(input); // BAD
        failedAsReader.XmlResolver = new XmlUrlResolver();
        failedAsReader.DtdProcessing = ((object)1 as DtdProcessing?) ?? DtdProcessing.Parse;
        failedAsReader.Read();
    }
}
