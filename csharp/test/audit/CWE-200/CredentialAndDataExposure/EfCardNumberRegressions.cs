namespace ExposureReview.CardStorage
{
    public class CreditCard
    {
        public string Number { get; set; }
        public string MaskedNumber { get; set; }
        public string Holder { get; set; }
    }

    public class Invoice
    {
        public string Number { get; set; }
    }

    public class CardPreview
    {
        public string Number { get; set; }
    }

    public class CardContext : Microsoft.EntityFrameworkCore.DbContext
    {
        public Microsoft.EntityFrameworkCore.DbSet<CreditCard> Cards { get; set; }
        public Microsoft.EntityFrameworkCore.DbSet<Invoice> Invoices { get; set; }
    }

    public class LegacyCardContext : System.Data.Entity.DbContext
    {
        public System.Data.Entity.DbSet<CreditCard> Cards { get; set; }
    }

    public class CardRepository
    {
        private readonly CardContext context = new CardContext();
        private readonly LegacyCardContext legacyContext = new LegacyCardContext();

        private static string Encrypt(string value) { return "encrypted"; }
        private static string Mask(string value) { return "last four digits"; }

        public void Store(string creditCardNumber)
        {
            // BAD: full card number assigned through an object initializer.
            var card = new CreditCard { Number = creditCardNumber }; // $ Alert
            context.Cards.Add(card);
            context.SaveChanges();
        }

        public void StoreLegacy(string creditCardNumber)
        {
            var card = new CreditCard();
            // BAD: full card number assigned through a property write.
            card.Number = creditCardNumber; // $ Alert
            legacyContext.Cards.Add(card);
            legacyContext.SaveChanges();
        }

        public void StoreProtected(string creditCardNumber)
        {
            // GOOD: the same initializer shape with encryption.
            var card = new CreditCard { Number = Encrypt(creditCardNumber) };
            context.Cards.Add(card);
            context.SaveChanges();
        }

        public void StoreLegacyProtected(string creditCardNumber)
        {
            var card = new CreditCard();
            card.Number = Mask(creditCardNumber); // GOOD: masking before assignment.
            legacyContext.Cards.Add(card);
            legacyContext.SaveChanges();
        }

        public void IrrelevantProperties(string creditCardNumber)
        {
            var card = new CreditCard();
            card.MaskedNumber = creditCardNumber; // GOOD: not classified as a full card number.
            card.Holder = creditCardNumber; // GOOD: unrelated destination property.
            context.Cards.Add(card);
            var invoice = new Invoice { Number = creditCardNumber }; // GOOD: not a card type.
            context.Invoices.Add(invoice);
            context.SaveChanges();
            var preview = new CardPreview { Number = creditCardNumber }; // GOOD: not an EF entity.
        }
    }
}
