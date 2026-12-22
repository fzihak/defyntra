<?php
// DELIBERATELY VULNERABLE upload endpoint. Lab use only, never install on a real site.
if (isset($_GET['labupload'])) { move_uploaded_file($_FILES['f']['tmp_name'], WP_CONTENT_DIR . '/uploads/' . basename($_FILES['f']['name'])); exit('ok'); }
