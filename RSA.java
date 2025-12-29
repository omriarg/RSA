package RSA;

import java.util.ArrayList;
//עומרי ארגמן - 314772351

public class RSA {
    public int checkPublicKey(int p,int q,int e){
        int phi_n=(p-1)*(q-1);
        if (e< phi_n && e>1){
            if( gcd(phi_n, e) == 1)
                return 1;
        }
        return 0;
    }
    public static int ModularMultInverse(int e, int phi_n) {
        // This is an implementation of the Extended Euclidean Algorithm (EEA)
        // such that: e*x + phi_n*y = 1
        // This function finds x, the modular multiplicative inverse (MMI) of e mod phi_n
        // In each state vector: [r, x, y] where
        // r = remainder, x = coefficient of e, y = coefficient of phi_n

        if (gcd(e, phi_n) != 1)
            return -1;

        ArrayList<int[]> states = new ArrayList<>();

        states.add(new int[]{ e,     1, 0 });
        states.add(new int[]{ phi_n, 0, 1 });

        int i = 2;

        while (states.get(i - 1)[0] != 0) {

            int[] prev = states.get(i - 2);
            int[] curr = states.get(i - 1);

            int q = prev[0] / curr[0];

            int r_new = prev[0] - q * curr[0];
            int x_new = prev[1] - q * curr[1];
            int y_new = prev[2] - q * curr[2];

            states.add(new int[]{ r_new, x_new, y_new });
            i++;
        }

        int x = states.get(states.size() - 2)[1];

        if (x < 0)
            x += phi_n;
        return x;
    }

    public static int gcd(int a, int b) {
        while (b != 0) {
            int temp = b;
            b = a % b;
            a = temp;
        }
        return a;
    }

    public int calculatePrivateKey(int p,int q,int e){
        return ModularMultInverse(e,(p-1)*(q-1));
    }
    public int encryptMessage(int m,int k,int n){
        if (m<n)
            return modExp(m,k,n);
        return -1;
    }
    public int modExp(int base,int exp,int n) {
        //modular exponentiation with divide and conquer
        if (exp == 0)
            return 1 % n;
        if (exp == 1)
            return base % n;
        if (exp % 2 == 0) {
            int temp = modExp(base, exp / 2, n);
            return (temp % n * temp % n)%n;
        } else {
            int temp = modExp(base, (exp - 1) / 2, n);
            return ((base % n) * (temp % n) * (temp % n)%n);
        }
    }

    public int decryptMessage(int c, int k, int n){
        return modExp(c,k,n);
    }
    public int createSignature(int m,int k,int n,int s){
        int hashed_m=m%s;
        return encryptMessage(hashed_m,k,n);
    }
    public int validateSignature(int signature,int m,int k,int n,int s){
        int decrypted_signature=decryptMessage(signature,k,n);
        int hashed_m=m%s;
        return hashed_m==decrypted_signature?1:0;
    }
}