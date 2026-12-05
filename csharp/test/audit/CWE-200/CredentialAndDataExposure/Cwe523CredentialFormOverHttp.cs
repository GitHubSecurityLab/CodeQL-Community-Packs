using System.Web;

namespace Cwe523
{
    public class LoginPage
    {
        // CWE-523: a login form posting credentials to an http:// endpoint.
        public void Bad(HttpRequest req, HttpResponse resp)
        {
            resp.Write("<form action='http://hostname.com/j_security_check' method='post'>"); // $ Alert
            resp.Write("<table>");
            resp.Write("<tr><td>Name:</td>");
            resp.Write("<td><input type='text' name='j_username'></td></tr>");
            resp.Write("<tr><td>Password:</td>");
            resp.Write("<td><input type='password' name='j_password' size='8'></td>");
            resp.Write("</tr>");
            resp.Write("</table><br />");
            resp.Write("<input type='submit' value='login'>");
            resp.Write("</form>");
        }

        // CWE-523: the whole form is a single string.
        public void BadSingleString(HttpResponse resp)
        {
            resp.Write("<form method=\"post\" action=\"HTTP://example.com/login\"><input type=\"password\" name=\"pw\"></form>"); // $ Alert
        }

        // Safe: credentials are posted over TLS.
        public void GoodHttps(HttpRequest req, HttpResponse resp)
        {
            resp.Write("<form action='https://hostname.com/j_security_check' method='post'>");
            resp.Write("<td><input type='text' name='j_username'></td></tr>");
            resp.Write("<td><input type='password' name='j_password' size='8'></td>");
            resp.Write("</form>");
        }

        // Safe: an http:// form that does not collect a password.
        public void GoodNoPassword(HttpResponse resp)
        {
            resp.Write("<form action='http://hostname.com/search' method='get'>");
            resp.Write("<input type='text' name='q'>");
            resp.Write("</form>");
        }

        // CWE-598: GET places the password field in the request URL.
        public void BadGetPassword(HttpResponse resp)
        {
            resp.Write("<form action='/login' method='get'>"); // $ Alert
            resp.Write("<input type='password' name='password'>");
            resp.Write("</form>");
        }

        // Safe: a password field is submitted using POST, not GET.
        public void GoodPostPassword(HttpResponse resp)
        {
            resp.Write("<form action='/login' method='post'>");
            resp.Write("<input type='password' name='password'>");
            resp.Write("</form>");
        }

        public void BadDefaultGet(HttpResponse resp)
        {
            resp.Write("<form action='/login'><input type='password' name='password'></form>"); // $ Alert
        }

        public void BadDefaultGetSplit(HttpResponse resp)
        {
            resp.Write("<form action='/login'>"); // $ Alert
            resp.Write("<input type='password' name='password'>");
            resp.Write("</form>");
        }

        public void GoodSeparateForms(HttpResponse resp)
        {
            resp.Write("<form action='http://example.com/search' method='get'>");
            resp.Write("<input type='text' name='q'></form>");
            resp.Write("<form action='https://example.com/login' method='post'>");
            resp.Write("<input type='password' name='password'></form>");
        }

        public void GoodSeparateFormsOneLiteral(HttpResponse resp)
        {
            resp.Write("<form action='http://example.com/search' method='get'><input type='text' name='q'></form><form action='https://example.com/login' method='post'><input type='password' name='password'></form>");
        }

        public void GoodDifferentResponses(HttpResponse first, HttpResponse second)
        {
            first.Write("<form action='http://example.com/search' method='get'>");
            second.Write("<form action='https://example.com/login' method='post'>");
            second.Write("<input type='password' name='password'></form>");
            first.Write("</form>");
        }
    }
}
