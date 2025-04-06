package pemks.servlet;/**
 * @description: TODO 
 * @author kl
 * @date 2025/4/4 下午9:38
 * @version 1.0
 */
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import pemks.util.DBUtil;


import java.io.*;
import java.sql.*;

@WebServlet(
        name = "FileServlet",
        urlPatterns = {"/smartgrid/post_CT", "/smartgrid/download_id"},
        asyncSupported = true
)
public class FileServlet extends HttpServlet {

    // 保存加密索引
    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        String ct = request.getParameter("upload_CT");
        String owner = request.getParameter("upload_DO");
        String keywords = request.getParameter("keywords");

        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;

        try {
            conn = DBUtil.getConnection();
            String sql = "INSERT INTO encrypted_files(ct, owner, keywords) VALUES(?,?,?)";
            pstmt = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS);
            pstmt.setString(1, ct);
            pstmt.setString(2, owner);
            pstmt.setString(3, keywords);
            pstmt.executeUpdate();

            rs = pstmt.getGeneratedKeys();
            if(rs.next()) {
                response.getWriter().print(rs.getInt(1));
            }
        } catch(SQLException e) {
            response.sendError(500, "Database error");
        } finally {
            DBUtil.close(conn, pstmt, rs);
        }
    }

    // 下载加密文件
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        int fileId = Integer.parseInt(request.getParameter("file_id"));

        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;

        try {
            conn = DBUtil.getConnection();
            String sql = "SELECT ct FROM encrypted_files WHERE id=?";
            pstmt = conn.prepareStatement(sql);
            pstmt.setInt(1, fileId);
            rs = pstmt.executeQuery();

            if(rs.next()) {
                response.getWriter().print(rs.getString("ct"));
            } else {
                response.sendError(404, "File not found");
            }
        } catch(SQLException e) {
            response.sendError(500, "Database error");
        } finally {
            DBUtil.close(conn, pstmt, rs);
        }
    }
}
