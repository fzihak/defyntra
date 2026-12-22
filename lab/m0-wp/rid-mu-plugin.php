<?php
// Defyntra lab: tag every WordPress SQL statement with the web server's request ID.
if (!empty($_SERVER['RID']) && preg_match('/^[0-9a-f]{32}$/', $_SERVER['RID']))
    add_filter('query', fn($q) => rtrim($q, "; \n\t") . ' /*rid=' . $_SERVER['RID'] . '*/', PHP_INT_MAX);
