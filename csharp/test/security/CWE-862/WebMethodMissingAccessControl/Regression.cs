using System.Web.Services;

namespace Example
{
    public class CustomAuthorizationAttribute : System.Web.Http.Filters.AuthorizationFilterAttribute { }
    public class DerivedAuthorizationAttribute : CustomAuthorizationAttribute { }
    public class RequireAuthorizationAttribute : System.Attribute { }

    public class DataService : WebService
    {
        // BAD: public service methods are remotely callable.
        [WebMethod]
        public void ATMWithdraw() { System.Console.WriteLine("withdraw"); }

        // BAD: a word after an initialism can identify a state-changing operation.
        [WebMethod]
        public void XMLUpdate() { System.Console.WriteLine("update"); }

        // GOOD: an initialism followed by a non-edit word is not an edit operation.
        [WebMethod]
        public void XMLUpdated() { System.Console.WriteLine("updated"); }

        // GOOD: private methods are not exposed as ASMX operations.
        [WebMethod]
        private void TransferPrivate() { System.Console.WriteLine("transfer"); }

        // BAD: Web API filters do not run for ASMX.
        [WebMethod, CustomAuthorization]
        public void WithdrawFiltered() { System.Console.WriteLine("withdraw"); }

        // BAD: indirect subclasses of Web API filters do not run for ASMX either.
        [WebMethod, DerivedAuthorization]
        public void DepositFiltered() { System.Console.WriteLine("deposit"); }

        // GOOD: this unrelated authorization attribute is not a Web API filter.
        [WebMethod, RequireAuthorization]
        public void RemoveAuthorized() { System.Console.WriteLine("remove"); }
    }

    public class BasePage : System.Web.UI.Page { }

    public class DataPage : BasePage
    {
        // BAD: public static page methods are remotely callable.
        [WebMethod]
        public static void UpdatePage() { System.Console.WriteLine("update"); }

        // GOOD: page instance methods are not remotely callable page methods.
        [WebMethod]
        public void UpdateInstance() { System.Console.WriteLine("update"); }

        // GOOD: private static page methods are not remotely callable.
        [WebMethod]
        private static void UpdatePrivate() { System.Console.WriteLine("update"); }
    }
}
