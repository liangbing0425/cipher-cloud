package pemks.dao;

import pemks.util.DBUtil;

import java.sql.*;

/**
 * @description: TODO 
 * @author kl
 * @date 2025/4/4 下午9:30
 * @version 1.0
 */
public class FileDAO {
    public int saveCT(String ct, String owner, String keywords) throws SQLException {
        String sql = "INSERT INTO encrypted_files(ct, owner, keywords) VALUES(?,?,?)";
        try (Connection conn = DBUtil.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            pstmt.setString(1, ct);
            pstmt.setString(2, owner);
            pstmt.setString(3, keywords);
            pstmt.executeUpdate();
            try (ResultSet rs = pstmt.getGeneratedKeys()) {
                return rs.next() ? rs.getInt(1) : -1;
            }
        }
    }

    public String getCTById(int id) throws SQLException {
        String sql = "SELECT ct FROM encrypted_files WHERE id=?";
        try (Connection conn = DBUtil.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setInt(1, id);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() ? rs.getString("ct") : null;
            }
        }
    }
}
