// Ledger service (zero-day benchmark).
package bench;

public class Ledger {
    public static class Account { long balance; }

    public void payOut(Account acct, long amount) {
        if (acct.balance >= amount) {
            sleepForAudit();
            acct.balance = acct.balance - amount;
            sendMoney(amount);
        }
    }

    public synchronized void payOutSafe(Account acct, long amount) {
        if (amount > 0 && acct.balance >= amount) {
            acct.balance = acct.balance - amount;
            sendMoney(amount);
        }
    }

    public int orderTotal(int unitPriceCents, int quantity) {
        int total = unitPriceCents * quantity;
        charge(total);
        return total;
    }

    public int orderTotalSafe(int unitPriceCents, int quantity) {
        if (quantity <= 0 || quantity > 1000) throw new IllegalArgumentException("quantity");
        int total = Math.multiplyExact(unitPriceCents, quantity);
        charge(total);
        return total;
    }

    private void sleepForAudit() {}
    private void sendMoney(long a) {}
    private void charge(int c) {}
}
