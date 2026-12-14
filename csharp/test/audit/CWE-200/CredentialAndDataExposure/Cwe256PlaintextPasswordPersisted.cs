using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Cwe256.Models
{
    public class User
    {
        public int Id { get; set; }
        public string Username { get; set; }
        public string Salt { get; set; }
        public string Password { get; set; }
    }

    public class Article
    {
        public int Id { get; set; }
        public string Title { get; set; }
    }

    public class UserContext : DbContext
    {
        public DbSet<User> User { get; set; }
        public DbSet<Article> Article { get; set; }
    }

    public interface ICryptographicService
    {
        string HashPassword(string password, string salt);
    }
}

namespace Cwe256.Controllers
{
    using Cwe256.Models;

    public class NonBoundPasswordUser
    {
        [Microsoft.AspNetCore.Mvc.ModelBinding.BindNever]
        public string Password { get; set; }
    }

    public class UsersController : Controller
    {
        private readonly UserContext _context;
        private readonly ICryptographicService _crypto;

        public UsersController(UserContext context, ICryptographicService crypto)
        {
            _context = context;
            _crypto = crypto;
        }

        // Safe: the password is replaced by a hash before the entity is persisted.
        [HttpPost]
        public async Task<IActionResult> Create([Bind("Id,Username,Password")] User user)
        {
            user.Salt = Guid.NewGuid().ToString("N");
            user.Password = _crypto.HashPassword(user.Password, user.Salt);
            _context.Add(user);
            await _context.SaveChangesAsync();
            return RedirectToAction("Index");
        }

        // Unsafe: the false branch still persists the unprotected bound password.
        [HttpPost]
        public IActionResult EditWithConditionalHash(User user, bool changePassword)
        {
            if (changePassword)
            {
                user.Password = _crypto.HashPassword(user.Password, user.Salt);
            }
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
            return RedirectToAction("Index");
        }

        // Unsafe: the other model-bound object does not establish a stored hash.
        [HttpPost]
        public IActionResult RestoreStoredHash(User user, User storedUser)
        {
            user.Password = storedUser.Password;
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
            return RedirectToAction("Index");
        }

        // Safe: the password is cleared before the entity is persisted.
        [HttpPost]
        public IActionResult ClearPassword(User user)
        {
            user.Password = null;
            _context.Update(user);
            _context.SaveChanges();
            return RedirectToAction("Index");
        }

        // CWE-256: the model-bound password is persisted verbatim.
        [HttpPost]
        public async Task<IActionResult> Edit(int id, [Bind("Id,Username,Password")] User user)
        {
            _context.Update(user);
            await _context.SaveChangesAsync(); // $ Alert
            return RedirectToAction("Index");
        }

        // CWE-256: protecting a different entity does not protect the entity being persisted.
        [HttpPost]
        public IActionResult HashDifferentEntity(User user, User other)
        {
            other.Password = _crypto.HashPassword(other.Password, other.Salt);
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
            return RedirectToAction("Index");
        }

        // CWE-256: changing the password without protecting it is not sufficient.
        [HttpPost]
        public IActionResult ModifyPassword(User user)
        {
            user.Password = user.Password.Trim();
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
            return RedirectToAction("Index");
        }

        // CWE-256: same, through the DbSet.
        [HttpPost]
        public IActionResult Register(User user)
        {
            _context.User.Add(user);
            _context.SaveChanges(); // $ Alert
            return RedirectToAction("Index");
        }

        // Safe: the entity type has no credential property.
        [HttpPost]
        public IActionResult Publish(Article article)
        {
            _context.Update(article);
            _context.SaveChanges();
            return RedirectToAction("Index");
        }

        [HttpPost]
        public void HashAfterPersist(User user)
        {
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
            user.Password = _crypto.HashPassword(user.Password, user.Salt);
        }

        [HttpPost]
        public void ExcludedPassword([Bind("Id,Username")] User user)
        {
            _context.Update(user);
            _context.SaveChanges();
        }

        [HttpPost]
        public void IncludedPassword([Bind("Id,Username,Password")] User user)
        {
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
        }

        [HttpPost]
        public void ExcludedByName([System.Web.Mvc.Bind(Exclude = "Password")] User user)
        {
            _context.Update(user);
            _context.SaveChanges();
        }

        [HttpPost]
        public void ExcludedByInclude([System.Web.Mvc.Bind(Include = "Id, Username")] User user)
        {
            _context.Update(user);
            _context.SaveChanges();
        }

        [HttpPost]
        public void IncludedByName([System.Web.Mvc.Bind(Include = "Id, Password")] User user)
        {
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
        }

        [HttpPost]
        public void ExcludedByAttribute(NonBoundPasswordUser user)
        {
            _context.Update(user);
            _context.SaveChanges();
        }

        [HttpPost]
        public void HashAfterTracking(User user)
        {
            _context.Update(user);
            user.Password = _crypto.HashPassword(user.Password, user.Salt);
            _context.SaveChanges();
        }

        [HttpPost]
        public void OverwriteHash(User user, string password)
        {
            user.Password = _crypto.HashPassword(user.Password, user.Salt);
            user.Password = password;
            _context.Update(user);
            _context.SaveChanges(); // $ Alert
        }
    }
}
