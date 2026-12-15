using System;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using Microsoft.EntityFrameworkCore;

namespace Cwe312.Models
{
    public class OrderPayment
    {
        public int OrderId { get; set; }
        public string CreditCardNumber { get; set; }
        public string MaskedCardNumber { get; set; }
        public DateTime ExpirationDate { get; set; }
        public string ApprovalCode { get; set; }
    }

    public class StoreContext : DbContext
    {
        public DbSet<OrderPayment> OrderPayments { get; set; }
    }

    public class CardVault
    {
        public static string Encrypt(string value) { return value; }
    }

    public class OrderRepository
    {
        private readonly StoreContext _context;

        public OrderRepository(StoreContext context) { _context = context; }

        // CWE-312: full card number persisted in cleartext.
        public void CreateOrderPayment(int orderId, string creditCardNumber, DateTime expirationDate, string approvalCode)
        {
            var orderPayment = new OrderPayment()
            {
                CreditCardNumber = creditCardNumber, // $ Alert
                ApprovalCode = approvalCode,
                ExpirationDate = expirationDate,
                OrderId = orderId
            };
            _context.OrderPayments.Add(orderPayment);
            _context.SaveChanges();
        }

        // Safe: card number encrypted / masked before persisting.
        public void CreateOrderPaymentProtected(int orderId, string creditCardNumber)
        {
            var orderPayment = new OrderPayment();
            orderPayment.OrderId = orderId;
            orderPayment.CreditCardNumber = CardVault.Encrypt(creditCardNumber);
            orderPayment.MaskedCardNumber = "************" + creditCardNumber.Substring(creditCardNumber.Length - 4);
            _context.OrderPayments.Add(orderPayment);
            _context.SaveChanges();
        }
    }

    public class CreditCard
    {
        public string Filename { get; set; }
        public string Username { get; set; }
        public string Number { get; set; }
        public DateTime Expiry { get; set; }

        private XDocument ReadCreditCardFile()
        {
            return XDocument.Load(Filename);
        }

        private void WriteCreditCardFile(XDocument xmlDocument)
        {
            using (var writeStream = File.Open(Filename, FileMode.Create))
            {
                var writer = new StreamWriter(writeStream);
                xmlDocument.Save(writer);
                writer.Close();
            }
        }

        // CWE-312: card number written to an XML file in cleartext.
        public void InsertCardForUser()
        {
            XDocument document = ReadCreditCardFile();
            var root = document.Root;
            root.Add(new XElement("CreditCard",
                new XElement("Username", Username),
                new XElement("Number", Number), // $ Alert
                new XElement("Expiry", Expiry)));
            WriteCreditCardFile(document);
        }

        // CWE-312: update of an existing card entry.
        public void UpdateCardForUser()
        {
            XDocument document = ReadCreditCardFile();
            var ccElement = document.Descendants("CreditCard").FirstOrDefault();
            var numberElement = ccElement.Element("Number");
            numberElement.Value = Number; // $ Alert
            WriteCreditCardFile(document);
        }

        // CWE-312: chained element lookup with an explicit `this` qualifier.
        public void UpdateCardForUserChained()
        {
            XDocument document = this.ReadCreditCardFile();
            var xElement = document.Descendants("CreditCard").FirstOrDefault(c => c.Element("Username").Value.Equals(Username));
            xElement.Element("Expiry").Value = this.Expiry.ToString();
            xElement.Element("Number").Value = this.Number; // $ Alert
            WriteCreditCardFile(document);
        }

        // Safe: only the user name is written.
        public void InsertUser()
        {
            XDocument document = ReadCreditCardFile();
            document.Root.Add(new XElement("Username", Username));
            WriteCreditCardFile(document);
        }

        public void SaveCardToPath()
        {
            XDocument document = ReadCreditCardFile();
            document.Root.Add(new XElement("Number", Number)); // $ Alert
            document.Save(Filename);
        }

        public void SaveCardToStringWriter()
        {
            XDocument document = ReadCreditCardFile();
            document.Root.Add(new XElement("Number", Number));
            document.Save(new StringWriter());
        }

        public void SaveNewCardDocument()
        {
            var document = new XDocument(new XElement("Number", Number)); // $ Alert
            document.Save(Filename);
        }

        public void SaveNewCardDocumentToStringWriter()
        {
            var document = new XDocument(new XElement("Number", Number));
            document.Save(new StringWriter());
        }

        public void SaveDifferentTree()
        {
            XDocument cardDocument = ReadCreditCardFile();
            cardDocument.Root.Add(new XElement("Number", Number));
            var otherDocument = new XDocument(new XElement("User", Username));
            otherDocument.Save(Filename);
        }

        public void SaveReplacedTree()
        {
            XDocument document = ReadCreditCardFile();
            document.Root.Add(new XElement("Number", Number));
            document = new XDocument(new XElement("User", Username));
            document.Save(Filename);
        }

        public void SaveDifferentReceiverTree()
        {
            var left = new XmlDocumentHolder { Document = ReadCreditCardFile() };
            var right = new XmlDocumentHolder { Document = ReadCreditCardFile() };
            left.Document.Root.Add(new XElement("Number", Number));
            right.Document.Save(Filename);
        }
    }

    public class XmlDocumentHolder
    {
        public XDocument Document { get; set; }
    }
}
