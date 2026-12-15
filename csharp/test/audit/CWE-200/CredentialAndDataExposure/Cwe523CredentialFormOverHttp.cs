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

        public void AttributeBoundaries(HttpResponse resp)
        {
            resp.Write("<form data-action='http://example.com/login' method='post'><input type='password'></form>"); // GOOD
            resp.Write("<form action='http://example.com/login' method='post'><input data-type='password' type='text'></form>"); // GOOD
            resp.Write("<form method='get'><input data-type='password' type='text'></form>"); // GOOD
            // BAD: actual action and type attributes follow similarly named ones.
            resp.Write("<form data-action='https://example.com' ACTION = \"HTTP://example.com/login\" method='post'><input data-type='text' TYPE = 'password'></form>"); // $ Alert
            resp.Write("<form method='get'><input data-type='text' type=password></form>"); // $ Alert
            resp.Write("<form title=\" data-action=x action='http://example.com'\" method='post'><input type='password'></form>"); // GOOD
            resp.Write("<form action='http://example.com' method='post'><input title=\" type='password'\" type='text'></form>"); // GOOD
            resp.Write("<form method='get'><input title=\" type='password'\" type='text'></form>"); // GOOD
            resp.Write("<form title=\" action='https://example.com'\" action='http://example.com' method='post'><input title=\" type='text'\" type='password'></form>"); // $ Alert
            resp.Write("<form action='http://example.com' method='post'><input type='password-extra'></form>"); // GOOD
        }

        public void MethodValues(HttpResponse resp)
        {
            // BAD: invalid or missing methods default to GET.
            resp.Write("<form method=''><input type='password'></form>"); // $ Alert
            resp.Write("<form method='put'><input type='password'></form>"); // $ Alert
            resp.Write("<form method='getaway'><input type='password'></form>"); // $ Alert
            resp.Write("<form method='postscript'><input type='password'></form>"); // $ Alert
            resp.Write("<form method=' post '><input type='password'></form>"); // $ Alert
            resp.Write("<form data-method='post'><input type='password'></form>"); // $ Alert
            resp.Write("<form data-method='post' method='get'><input type='password'></form>"); // $ Alert
            resp.Write("<form title=\" method='post'\"><input type='password'></form>"); // $ Alert
            resp.Write("<form method='get' method='post'><input type='password'></form>"); // $ Alert
            resp.Write("<form data-method='get' method='post'><input type='password'></form>"); // GOOD
            resp.Write("<form title=\" method='get'\" method='post'><input type='password'></form>"); // GOOD
            resp.Write("<form method='post' method='get'><input type='password'></form>"); // GOOD
            resp.Write("<form method='PoSt'><input type='password'></form>"); // GOOD
            resp.Write("<form method=POST><input type='password'></form>"); // GOOD
            resp.Write("<form method=\"dialog\"><input type='password'></form>"); // GOOD
            resp.Write("<form method=dialog><input type='password'></form>"); // GOOD
            resp.Write("<form action='http://example.com/login' method='dialog'><input type='password'></form>"); // GOOD
            resp.Write("<form action='http://example.com/login' data-method='dialog' method='post'><input type='password'></form>"); // $ Alert
            resp.Write("<form title='a > b' method='post'><input type='password'></form>"); // GOOD
            resp.Write("<form method='get'><input title='a > b' type='password'></form>"); // $ Alert
            resp.Write("<form title='a > b' action='http://example.com/login' method='post'><input type='password'></form>"); // $ Alert
            resp.Write("<form title='a > b' action='https://example.com/login' method='post'><input type='password'></form>"); // GOOD
        }
    }
}
