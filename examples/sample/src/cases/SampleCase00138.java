/*
 * Synthetic sample case for appsec-triage-bench. Category sqli, CWE-89.
 * Written for this project (MIT). Not taken from any benchmark.
 */
package org.example.sample.testcode;

import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@WebServlet(value = "/sqli-00/SampleCase00138")
public class SampleCase00138 extends HttpServlet {

    @Override
    public void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        try {
            String input = request.getCookies() == null ? "" : request.getCookies()[0].getValue();
            StringBuilder sb = new StringBuilder();
            sb.append("id-").append(input);
            String value = sb.toString();
            stmt.executeUpdate("UPDATE users SET seen = 1 WHERE name = '" + value + "'");
        } catch (Exception e) {
            throw new ServletException(e); // sample cases keep error handling minimal
        }
    }

    @Override
    public void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        doPost(request, response);
    }
}
