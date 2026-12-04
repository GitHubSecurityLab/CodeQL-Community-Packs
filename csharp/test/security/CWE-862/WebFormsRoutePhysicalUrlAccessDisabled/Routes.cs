namespace System.Web.Routing
{
    public class RouteValueDictionary { }

    public class RouteCollection
    {
        public void MapPageRoute(string routeName, string routeUrl, string physicalFile) { }
        public void MapPageRoute(string routeName, string routeUrl, string physicalFile, bool checkPhysicalUrlAccess) { }
        public void MapPageRoute(string routeName, string routeUrl, string physicalFile, bool checkPhysicalUrlAccess, RouteValueDictionary defaults) { }
    }
}

namespace Routing
{
    using System.Web.Routing;

    public class OtherRoutes
    {
        public void MapPageRoute(string routeName, string routeUrl, string physicalFile, bool checkPhysicalUrlAccess) { }
    }

    public class RouteConfig
    {
        const bool SkipPhysicalCheck = false;

        public void RegisterRoutes(RouteCollection routes, OtherRoutes other, bool flag)
        {
            routes.MapPageRoute("orders", "orders", "~/Orders.aspx", checkPhysicalUrlAccess: false); // BAD
            routes.MapPageRoute("invoices", "invoices", "~/Invoices.aspx", false); // BAD
            routes.MapPageRoute("reports", "reports", "~/Reports.aspx", SkipPhysicalCheck); // BAD
            routes.MapPageRoute("users", "users", "~/Users.aspx", false, new RouteValueDictionary()); // BAD

            routes.MapPageRoute("public", "public", "~/Public.aspx", checkPhysicalUrlAccess: true); // GOOD
            routes.MapPageRoute("home", "home", "~/Home.aspx", true); // GOOD
            routes.MapPageRoute("about", "about", "~/About.aspx"); // GOOD: defaults to true
            routes.MapPageRoute("dynamic", "dynamic", "~/Dynamic.aspx", flag); // GOOD: not a constant
            other.MapPageRoute("other", "other", "~/Other.aspx", false); // GOOD: not System.Web.Routing
        }
    }
}
