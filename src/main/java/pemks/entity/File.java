package pemks.entity;/**
 * @description: TODO 
 * @author kl
 * @date 2025/4/6 下午8:23
 * @version 1.0
 */

public class File {
    private int id;
    private String owner;
    private String cipherText;

    public File(int id, String owner, String cipherText) {
        this.id = id;
        this.owner = owner;
        this.cipherText = cipherText;
    }

    public int getId() {
        return id;
    }

    public void setId(int id) {
        this.id = id;
    }

    public String getOwner() {
        return owner;
    }

    public void setOwner(String owner) {
        this.owner = owner;
    }

    public String getCipherText() {
        return cipherText;
    }

    public void setCipherText(String cipherText) {
        this.cipherText = cipherText;
    }
}
