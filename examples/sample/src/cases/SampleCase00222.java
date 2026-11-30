/*
 * Synthetic sample case for appsec-triage-bench. Category trustbound, CWE-501.
 * Written for this project (MIT). Not taken from any benchmark.
 */
package org.example.sample.testcode;

import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@WebServlet(value = "/trustbound-00/SampleCase00222")
public class SampleCase00222 extends HttpServlet {

    @Override
    public void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        try {
            String input = request.getParameter("p");
            StringBuilder sb = new StringBuilder();
            sb.append("id-").append(input);
            String value = sb.toString();
            request.getSession().setAttribute("user", value);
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
