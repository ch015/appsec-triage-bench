/*
 * Synthetic sample case for appsec-triage-bench. Category hash, CWE-328.
 * Written for this project (MIT). Not taken from any benchmark.
 */
package org.example.sample.testcode;

import java.io.IOException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

@WebServlet(value = "/hash-00/SampleCase00283")
public class SampleCase00283 extends HttpServlet {

    @Override
    public void doPost(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        try {
            String input = request.getCookies() == null ? "" : request.getCookies()[0].getValue();
            String alg = "SHA-256";
            String value = input;
            javax.crypto.Mac.getInstance("Hmac" + alg.replace("-", "")).doFinal(value.getBytes());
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
