using System;
using System.IO;
using System.Reflection;

namespace AssemblyLoadRelativePathTests
{
    class AssemblyLoadCases
    {
        private const string PluginName = "plugin.dll";

        public void RelativePaths()
        {
            Assembly.LoadFrom("plugins/plugin.dll"); // BAD
            Assembly.UnsafeLoadFrom("plugin.dll"); // BAD
            Assembly.LoadFrom(PluginName); // BAD
            string relative = "plugins/local.dll";
            Assembly.LoadFrom(relative); // BAD
            Assembly.LoadFrom(@"C:plugins\plugin.dll"); // BAD
        }

        public void FileLikeIdentities()
        {
            Assembly.Load("plugin.dll"); // BAD
            string identity = "plugin.EXE";
            Assembly.Load(identity); // BAD
#pragma warning disable 618
            Assembly.LoadWithPartialName("plugin.exe"); // BAD
#pragma warning restore 618
        }

        public void SafeLoads(string dynamicPath)
        {
            Assembly.LoadFrom(@"C:\plugins\plugin.dll"); // GOOD
            Assembly.LoadFrom("/opt/plugins/plugin.dll"); // GOOD
            Assembly.LoadFrom(@"\\server\share\plugin.dll"); // GOOD
            Assembly.LoadFrom(Path.Combine(AppContext.BaseDirectory, "plugin.dll")); // GOOD
            string root = @"C:\plugins\";
            string fileName = "plugin.dll";
            Assembly.LoadFrom(root + fileName); // GOOD
            Assembly.Load("Plugin"); // GOOD
            Assembly.Load("Plugin, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"); // GOOD
            Assembly.Load(new byte[] { 1, 2, 3 }); // GOOD
            OtherLoader.LoadFrom("plugin.dll"); // GOOD
            Assembly.LoadFrom(dynamicPath); // GOOD: the path is not a known constant
            Assembly.UnsafeLoadFrom(@"C:\plugins\plugin.dll"); // GOOD
#pragma warning disable 618
            Assembly.LoadWithPartialName("Plugin"); // GOOD
#pragma warning restore 618
        }

        public void AssemblyUris()
        {
            Assembly.LoadFrom("file:///C:/plugins/plugin.dll"); // GOOD: absolute URI
            Assembly.LoadFrom("FILE://server/share/plugin.dll"); // GOOD: absolute URI
            Assembly.LoadFrom("file:/C:/plugins/plugin.dll"); // GOOD: absolute URI
            Assembly.LoadFrom("https://example.invalid/plugin.dll"); // GOOD: absolute URI
            Assembly.LoadFrom("file:plugin.dll"); // BAD: relative file name on Unix
            Assembly.Load("file:///C:/plugins/plugin.dll"); // BAD: Load takes an identity
        }

        public void NonFullyQualifiedPathsAndIdentities()
        {
            Assembly.LoadFrom(@"\plugins\plugin.dll"); // BAD
            Assembly.UnsafeLoadFrom(@"\plugins\unsafe.dll"); // BAD
            Assembly.Load(@"C:\plugins\plugin.dll"); // BAD
            Assembly.Load("/opt/plugins/plugin.dll"); // BAD
#pragma warning disable 618
            Assembly.LoadWithPartialName(@"C:\plugins\plugin.exe"); // BAD
#pragma warning restore 618
        }

        public void FoldedConstantsAndAssemblySubclasses()
        {
            string relative = "plugins/" + "folded.dll";
            Assembly.LoadFrom(relative); // BAD
            string identity = "folded" + ".dll";
            Assembly.Load(identity); // BAD
            string absolute = @"C:\plugins\" + "folded.dll";
            Assembly.LoadFrom(absolute); // GOOD
            string dynamicPath = "plugins/" + Environment.GetEnvironmentVariable("PLUGIN");
            Assembly.LoadFrom(dynamicPath); // GOOD
            InheritedAssembly.LoadFrom("inherited.dll"); // BAD
            HiddenAssembly.LoadFrom("not-a-loader.dll"); // GOOD
        }
    }

    class OtherLoader
    {
        public static void LoadFrom(string path) { }
    }

    class InheritedAssembly : Assembly { }

    class HiddenAssembly : Assembly
    {
        public new static Assembly LoadFrom(string path) { return null; }
    }
}
