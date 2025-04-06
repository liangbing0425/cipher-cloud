package pemks.servlet;/**
 * @description: TODO 
 * @author kl
 * @date 2025/4/4 下午9:39
 * @version 1.0
 */

import java.io.*;
import java.sql.*;
import java.util.*;

import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebInitParam;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import pemks.util.DBUtil;
import pemks.pemks_function;

@WebServlet(
        name = "SearchServlet",
        urlPatterns = "/smartgrid/Tw_search",
        initParams = {
                @WebInitParam(name = "maxResults", value = "100")
        }
)
public class SearchServlet extends HttpServlet {

    private pemks_function pf = new pemks_function();

    protected void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        String tw = request.getParameter("upload_Tw");
        List<Map<String, Object>> results = new ArrayList<>();

        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;

        try {
            conn = DBUtil.getConnection();
            String sql = "SELECT id, ct, owner FROM encrypted_files";
            pstmt = conn.prepareStatement(sql);
            rs = pstmt.executeQuery();

            while(rs.next()) {
                String ct = rs.getString("ct");
                Map<String, String> searchResult = pf.Search(
                        pf.bp, pf.G1, pf.G2, pf.GT, pf.Zq, ct, tw
                );

                if("true".equals(searchResult.get("flag"))) {
                    Map<String, Object> item = new HashMap<>();
                    item.put("id", rs.getInt("id"));
                    item.put("DO_name", rs.getString("owner"));
                    results.add(item);
                }
            }

            response.setContentType("application/json");
            response.getWriter().print(convertToJson(results));

        } catch(Exception e) {
            response.sendError(500, "Search error");
        } finally {
            DBUtil.close(conn, pstmt, rs);
        }
    }

    private String convertToJson(List<Map<String, Object>> list) {
        StringBuilder json = new StringBuilder("[");
        for(Map<String, Object> item : list) {
            json.append("{")
                    .append("\"id\":").append(item.get("id")).append(",")
                    .append("\"DO_name\":\"").append(item.get("DO_name")).append("\"")
                    .append("},");
        }
        if(!list.isEmpty()) json.deleteCharAt(json.length()-1);
        return json.append("]").toString();
    }
}
