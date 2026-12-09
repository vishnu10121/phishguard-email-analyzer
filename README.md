# PhishGuard

A local Flask website for analyzing URLs and email text with the supplied trained models. The interface is plain HTML, CSS, and JavaScript; it does not use Streamlit.

## Run locally

From the project directory in PowerShell:

```powershell
python -m pip install -r requirements.txt
python app.py
```

Open [http://127.0.0.1:5051](http://127.0.0.1:5051). Keep the four supplied `.pkl` files in `PhishGuard_Models/`.

To use another port in PowerShell, set `$env:PORT` before running `python app.py`.

## Deploy to Render

The root `render.yaml` configures a free Python web service with Gunicorn and a model-loading health check. Push the project to a **private GitHub repository** (including `PhishGuard_Models/`), then in Render choose **New → Blueprint** and connect that repository. Render will create the service from `render.yaml` and provide its public `onrender.com` URL.

The public website processes submitted email text and addresses on the hosted server. The app does not save that content, but it is sent to Render for inference. Free Render services sleep after 15 minutes without traffic and can take about a minute to wake.

The email analysis form accepts sender and recipient addresses, a subject and body, and an optional website link. Email subject/body are analyzed with the saved email model; a supplied link is analyzed with the saved URL model as part of the same submission. Sender and recipient are contextual only because the trained models have no sender/recipient features. The app extracts the 13 URL features required by the saved URL pipeline and supplies the email preprocessor with the six numeric features it expects. Prediction history and counts exist only in the running process; submitted email text, addresses, and URLs are not written to disk.

The interface displays model class `1` as phishing and class `0` as likely safe. Confirm this mapping against the labels used when training the models.
