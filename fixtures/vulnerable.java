// VULNERABLE Java fixture -- test data only.
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.util.Random;

public class Vuln {
    public void run(String input) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(System.in); // D-01
        Object o = ois.readObject();
        Runtime.getRuntime().exec(input); // C-07
        MessageDigest md = MessageDigest.getInstance("MD5"); // K-01
        Random r = new Random(); // K-07
        int token = r.nextInt();
        System.out.println(token + md.toString() + o.toString());
    }
}
