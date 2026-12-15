using System;
using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using System.Web.UI.WebControls;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Razor;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.AspNetCore.Mvc.TagHelpers;
using Microsoft.AspNetCore.Mvc.ViewFeatures;
using Microsoft.EntityFrameworkCore;
using Cwe256.Models;

namespace ExposureReview
{
    public class Exposure
    {
        private static string Decrypt(string value) { return value; }
        private static string Unprotect(string value) { return value; }

        public void LogRecoveredPassword(string storedPassword)
        {
            Console.WriteLine(Decrypt(storedPassword)); // $ Alert
            Console.WriteLine(Unprotect(storedPassword)); // $ Alert
        }

        public void SecondFormIsInsecure(HttpResponse response)
        {
            response.Write("<form action='/search' method='post'><input name='q'></form><form action='http://example.com/login' method='get'><input type='password' name='password'></form>"); // $ Alert
        }

        public void DistinctFormsDoNotShareAttributes(HttpResponse response)
        {
            response.Write("<form action='http://example.com/search' method='get'><input name='q'></form><form action='https://example.com/login' method='post'><input type='password' name='password'></form>");
        }

        public void DisabledLoggingConstant()
        {
            const bool enabled = false;
            new DbContextOptionsBuilder().EnableSensitiveDataLogging(enabled);
        }

        public byte[] SaltedMd5(string password, string salt)
        {
            using (MD5 md5 = MD5.Create())
            {
                return md5.ComputeHash(Encoding.UTF8.GetBytes(password + salt)); // $ Alert
            }
        }

        public void PasswordModeReset(string password)
        {
            var box = new TextBox();
            box.TextMode = TextBoxMode.Password;
            box.TextMode = TextBoxMode.SingleLine;
            box.Text = password; // $ Alert
        }

        public void ConditionalPasswordMode(string password, bool mask)
        {
            var box = new TextBox();
            if (mask)
                box.TextMode = TextBoxMode.Password;
            box.Text = password; // $ Alert
        }

        public void PasswordModeStillEffective(string password)
        {
            var box = new TextBox();
            box.TextMode = TextBoxMode.Password;
            box.Text = password;
        }

        public void PasswordModeResetAfterWrite(string password)
        {
            var box = new TextBox();
            box.TextMode = TextBoxMode.Password;
            box.Text = password; // $ Alert
            box.TextMode = TextBoxMode.SingleLine;
        }

        private readonly TextBox lifecycleBox = new TextBox();

        public void Page_Init()
        {
            lifecycleBox.TextMode = TextBoxMode.Password;
        }

        public void Page_Load(string password)
        {
            lifecycleBox.Text = password; // $ Alert
        }

        public void Page_PreRender()
        {
            lifecycleBox.TextMode = TextBoxMode.SingleLine;
        }

        public void PasswordOnlyInWhere(string password)
        {
            var command = new SqlCommand("UPDATE Users SET FailedAttempts = FailedAttempts + 1 WHERE Password = @Password", null);
            command.Parameters.AddWithValue("@Password", password);
        }

        public void PasswordInSet(string password)
        {
            var command = new SqlCommand("UPDATE Users SET Password = @Password WHERE Id = 1", null);
            command.Parameters.AddWithValue("@Password", password); // $ Alert
        }

        public void PasswordPrefixCollisionOnlyInWhere(string password, string passwordHash)
        {
            var command = new SqlCommand("UPDATE Users SET PasswordHash = @PasswordHash WHERE Password = @Password", null);
            command.Parameters.AddWithValue("@Password", password);
        }
    }

    public class EntityWrapper
    {
        public User Current;
    }

    public class PersistenceController : Controller
    {
        private readonly UserContext context = new UserContext();
        private static string HashPassword(string value) { return "hash"; }

        [HttpPost]
        public void UnchangedAttachment(User user)
        {
            context.Attach(user);
            context.SaveChanges();
        }

        [HttpPost]
        public void AliasOverwrite(User user, string password)
        {
            user.Password = HashPassword(user.Password);
            var alias = user;
            alias.Password = password;
            context.Update(user);
            context.SaveChanges(); // $ Alert
        }

        [HttpPost]
        public void HashThroughAlias(User user)
        {
            var alias = user;
            alias.Password = HashPassword(alias.Password);
            context.Update(user);
            context.SaveChanges();
        }

        [HttpPost]
        public void ConditionalAlias(User user, User other, bool choose)
        {
            var selected = choose ? user : other;
            selected.Password = HashPassword(selected.Password);
            context.Update(user);
            context.SaveChanges(); // $ Alert
        }

        [HttpPost]
        public void DifferentReceivers(User user, EntityWrapper left, EntityWrapper right)
        {
            left.Current = user;
            right.Current.Password = HashPassword(right.Current.Password);
            context.Update(left.Current);
            context.SaveChanges(); // $ Alert
        }

        [HttpPost]
        public void SameReceiver(User user, EntityWrapper left)
        {
            left.Current = user;
            left.Current.Password = HashPassword(left.Current.Password);
            context.Update(left.Current);
            context.SaveChanges();
        }
    }

    public class CardModel
    {
        [DataType(DataType.Password)]
        public string CreditCardNumber { get; set; }
        [PasswordPropertyText(true)]
        public string Password { get; set; }
        [PasswordPropertyText(false)]
        public string OtherPassword { get; set; }
    }

    public class CardView : RazorPage<CardModel>
    {
        public IModelExpressionProvider Provider { get; set; }
        public IHtmlHelper<CardModel> Html { get; set; }

        public override async System.Threading.Tasks.Task ExecuteAsync()
        {
            var helper = new InputTagHelper();
            helper.For = Provider.CreateModelExpression(ViewData, m => m.CreditCardNumber);
            helper.InputTypeName = "password";

            helper = new InputTagHelper();
            helper.For = Provider.CreateModelExpression(ViewData, m => m.CreditCardNumber);

            Write(Html.EditorFor(m => m.CreditCardNumber));

            helper = new InputTagHelper();
            helper.For = Provider.CreateModelExpression(ViewData, m => m.Password); // $ Alert

            helper = new InputTagHelper();
            helper.For = Provider.CreateModelExpression(ViewData, m => m.OtherPassword); // $ Alert

            Write(Html.EditorFor(m => m.Password)); // $ Alert
        }
    }
}
