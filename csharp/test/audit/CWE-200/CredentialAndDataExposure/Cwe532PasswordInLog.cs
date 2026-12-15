using Microsoft.Extensions.Logging;

namespace Cwe532
{
    public class User
    {
        public int Id { get; set; }
        public string Username { get; set; }
        public string Password { get; set; }

        public override string ToString()
        {
            return $"Id: {Id} UserName: {Username} Password: {Password}";
        }

        public string SafeToString()
        {
            return $"Id: {Id} UserName: {Username} Password: ******";
        }
    }

    public class Article
    {
        public int Id { get; set; }
        public string Title { get; set; }

        public override string ToString()
        {
            return $"Id: {Id} Title: {Title}";
        }
    }

    public class RedactedUser
    {
        public string Password { get; set; }

        private static string Mask(string value)
        {
            return "******";
        }

        public override string ToString()
        {
            return Mask(Password);
        }
    }

    public class UsersService
    {
        private readonly ILogger<UsersService> _logger;

        public UsersService(ILogger<UsersService> logger)
        {
            _logger = logger;
        }

        public void Create(User user, Article article)
        {
            // CWE-532: User.ToString() includes the password.
            _logger.LogInformation($"Creating the user {user.ToString()}"); // $ Alert
            // CWE-532: implicit ToString() through string interpolation.
            _logger.LogInformation($"Creating the user {user}"); // $ Alert
            // CWE-532: implicit ToString() through string concatenation.
            _logger.LogInformation("Creating the user " + user); // $ Alert
            // Safe: redacted representation.
            _logger.LogInformation($"Creating the user {user.SafeToString()}");
            // Safe: ToString() without credentials.
            _logger.LogInformation($"Creating the article {article}");
            // Safe: the password is masked inside ToString().
            _logger.LogInformation($"Creating the user {new RedactedUser()}");
            // Safe: not a log sink.
            System.Console.Out.Flush();
            string s = user.ToString();
        }

        public void LogObjects(User user, Article article, RedactedUser redacted)
        {
            System.Console.WriteLine(user); // $ Alert
            log4net.LogManager.GetLogger(typeof(UsersService)).Info(user); // $ Alert
            System.Console.WriteLine(article);
            System.Console.WriteLine(redacted);
        }
    }
}
