<?php
/**
 * VulLink server-side collector.
 *
 * Runs inside WordPress through WP-CLI and prints a JSON inventory of everything that can be checked
 * against VulLink (core, plugins incl. inactive and must-use, themes, PHP, web server, MySQL/MariaDB,
 * distro packages, bundled Composer and JavaScript libraries) plus integrity and configuration facts. It does not judge
 * them: the rules that turn facts into findings live in VulLink-Crawler (rules/default.yaml).
 *
 * Recommended: run it over SSH from your own machine, so neither this file nor the inventory is ever
 * stored on the server:
 *
 *     ssh user@server 'wp --path=/var/www/html eval-file -' < collect.php > inventory.json
 *
 * Or copy it to a folder OUTSIDE the web root (the inventory is a map for attackers):
 *
 *     wp --path=/var/www/html eval-file ~/vullink/collect.php output=~/vullink/inventory.json
 *
 * Options: no-checksums (skip the wordpress.org checksum checks), output=PATH (file with permissions 600).
 * Writing the inventory anywhere inside the WordPress/web directory is refused, and when requested
 * over HTTP this file answers 404 and does nothing.
 *
 * Read-only: it never changes files or settings. (WP-CLI's update checks cache their result in a
 * transient, exactly like opening the WordPress dashboard does.)
 * Match the result on a machine that can reach VulLink:  wpcrawler match inventory.json
 *
 * Compatible with PHP 7.2+ and WP-CLI 2.x.
 */

// Requested through a web server (e.g. accidentally uploaded to the web root): reveal nothing.
if ( 'cli' !== PHP_SAPI ) {
	if ( ! headers_sent() ) {
		http_response_code( 404 );
	}
	exit;
}
if ( ! defined( 'ABSPATH' ) || ! class_exists( 'WP_CLI' ) ) {
	fwrite( STDERR, "Run this with WP-CLI: wp eval-file collect.php output=~/inventory.json\n" );
	exit( 1 );
}

$vl_options        = isset( $args ) && is_array( $args ) ? $args : array();
$vl_skip_checksums = in_array( 'no-checksums', $vl_options, true );

/* ------------------------------------------------------------------ output destination (checked first) */

/** Directories that may be served over HTTP: WordPress itself, wp-content, uploads, and the parent of a
 *  WordPress-in-a-subdirectory install. */
function vl_web_roots() {
	$roots  = array( ABSPATH, WP_CONTENT_DIR );
	$upload = wp_get_upload_dir();
	if ( ! empty( $upload['basedir'] ) ) {
		$roots[] = $upload['basedir'];
	}
	$parent = dirname( rtrim( ABSPATH, '/' ) );
	if ( file_exists( $parent . '/index.php' ) || file_exists( $parent . '/.htaccess' ) ) {
		$roots[] = $parent;
	}
	$real = array();
	foreach ( $roots as $r ) {
		$rp = realpath( $r );
		if ( $rp ) {
			$real[] = rtrim( $rp, '/' ) . '/';
		}
	}
	return array_unique( $real );
}

function vl_is_public_path( $file ) {
	$dir = realpath( dirname( $file ) );
	if ( ! $dir ) {
		return false;
	}
	$dir = rtrim( $dir, '/' ) . '/';
	foreach ( vl_web_roots() as $root ) {
		if ( 0 === strpos( $dir, $root ) ) {
			return true;
		}
	}
	return false;
}

function vl_abort( $message ) {
	fwrite( STDERR, "VulLink collector: $message\n" );
	exit( 1 );
}

$vl_output = null;
foreach ( $vl_options as $opt ) {
	if ( 0 === strpos( $opt, 'output=' ) ) {
		$vl_output = substr( $opt, 7 );
		if ( 0 === strpos( $vl_output, '~/' ) && getenv( 'HOME' ) ) {
			$vl_output = getenv( 'HOME' ) . substr( $vl_output, 1 );
		}
	}
}
if ( $vl_output ) {
	if ( ! is_dir( dirname( $vl_output ) ) ) {
		vl_abort( 'output directory does not exist: ' . dirname( $vl_output ) );
	}
	if ( vl_is_public_path( $vl_output ) ) {
		vl_abort( "refusing to write the inventory inside the web root ($vl_output). Use a path outside it, e.g. output=~/inventory.json" );
	}
} else {
	// "> file": refuse before anything is written if stdout is a file inside the web root. Compare the file's
	// identity (device + inode), not just its path: the path the kernel reports can differ from the path
	// visible to PHP (bind mounts, Docker Desktop). Candidates: the reported path, and the same file name in
	// the current directory (the classic mistake: "> inventory.json" typed inside the WordPress folder).
	$out_stat = function_exists( 'fstat' ) ? @fstat( STDOUT ) : false;
	$target   = is_link( '/proc/self/fd/1' ) ? (string) readlink( '/proc/self/fd/1' ) : '';
	if ( $out_stat && $target && '/' === $target[0] && ( $out_stat['mode'] & 0170000 ) === 0100000 ) {
		$cwd = getcwd();
		foreach ( array_unique( array( $target, $cwd ? $cwd . '/' . basename( $target ) : '' ) ) as $candidate ) {
			$st = $candidate ? @stat( $candidate ) : false;
			if ( $st && $st['dev'] === $out_stat['dev'] && $st['ino'] === $out_stat['ino'] && vl_is_public_path( $candidate ) ) {
				vl_abort( "stdout is redirected into the web root ($candidate). Nothing was written, but the empty file exists: delete it and use output=~/inventory.json instead." );
			}
		}
	}
}

$inventory = array(
	'schema'      => 'vullink-inventory/1',
	'collectedAt' => gmdate( 'c' ),
	'collector'   => 'VulLink-Collector/0.1',
	'site'        => array(),
	'components'  => array(),
	'packages'    => array(),
	'libraries'   => array(),
	'findings'    => array(),
	'integrity'   => array(),
	'environment' => array(),
	'errors'      => array(),
);

/* ------------------------------------------------------------------ helpers */

function vl_component( &$inv, $type, $slug, $name, $version, $source, $details = array(), $notes = array() ) {
	$inv['components'][] = array(
		'type'    => $type,
		'slug'    => strtolower( (string) $slug ),
		'name'    => $name,
		'version' => ( '' === (string) $version ) ? null : (string) $version,
		'source'  => $source,
		'details' => $details,
		'notes'   => $notes,
	);
}

/** Run a WP-CLI command in-process; returns decoded JSON or null. */
function vl_wp_json( &$inv, $command ) {
	try {
		$out = WP_CLI::runcommand(
			$command,
			array( 'return' => 'all', 'exit_error' => false, 'launch' => false, 'parse' => false )
		);
	} catch ( \Throwable $e ) {
		$inv['errors'][] = "wp $command: " . $e->getMessage();
		return null;
	}
	if ( 0 !== (int) $out->return_code ) {
		$inv['errors'][] = "wp $command: " . trim( (string) $out->stderr );
		return null;
	}
	$data = json_decode( (string) $out->stdout, true );
	return is_array( $data ) ? $data : null;
}

/** Shell command output, or null if shell access is disabled/unavailable. */
function vl_shell( $command ) {
	if ( ! function_exists( 'shell_exec' ) ) {
		return null;
	}
	$disabled = array_map( 'trim', explode( ',', (string) ini_get( 'disable_functions' ) ) );
	if ( in_array( 'shell_exec', $disabled, true ) ) {
		return null;
	}
	$out = @shell_exec( $command . ' 2>&1' );
	return ( null === $out || false === $out ) ? null : trim( $out );
}

function vl_first_match( $pattern, $text ) {
	return ( is_string( $text ) && preg_match( $pattern, $text, $m ) ) ? $m[1] : null;
}

/* ------------------------------------------------------------------ site + core */

global $wp_version, $wpdb;
require ABSPATH . WPINC . '/version.php'; // authoritative core version, even if a plugin altered $wp_version

$inventory['site'] = array(
	'url'       => home_url(),
	'path'      => ABSPATH,
	'multisite' => is_multisite(),
	'locale'    => get_locale(),
);

$core_update = vl_wp_json( $inventory, 'core check-update --format=json' );
$core_latest = ( is_array( $core_update ) && ! empty( $core_update ) ) ? $core_update[0]['version'] : null;
vl_component(
	$inventory, 'core', 'wordpress', 'WordPress', $wp_version, 'wp-includes/version.php',
	array( 'status' => 'active', 'updateVersion' => $core_latest )
);

/* ------------------------------------------------------------------ plugins */

if ( ! function_exists( 'get_plugins' ) ) {
	require_once ABSPATH . 'wp-admin/includes/plugin.php';
}

$plugin_list = vl_wp_json( $inventory, 'plugin list --format=json --fields=name,status,version,update,update_version,file' );
$plugin_meta = get_plugins();

if ( is_array( $plugin_list ) ) {
	foreach ( $plugin_list as $p ) {
		if ( in_array( $p['status'], array( 'must-use', 'dropin' ), true ) ) {
			continue; // handled below
		}
		$file    = isset( $p['file'] ) ? $p['file'] : '';
		$meta    = isset( $plugin_meta[ $file ] ) ? $plugin_meta[ $file ] : array();
		$details = array(
			'status'        => $p['status'],
			'updateVersion' => ( 'available' === $p['update'] ) ? $p['update_version'] : null,
			'file'          => $file,
		);
		$notes = array();
		if ( ! empty( $meta['UpdateURI'] ) && false === strpos( $meta['UpdateURI'], 'wordpress.org' ) ) {
			$notes[] = 'Not distributed via wordpress.org (Update URI: ' . $meta['UpdateURI'] . '); its slug may differ in vulnerability databases.';
		}
		if ( 'inactive' === $p['status'] ) {
			$notes[] = 'Inactive, but its files are still on the server and can still be attacked directly. Remove it if unused.';
		}
		vl_component( $inventory, 'plugin', $p['name'], isset( $meta['Name'] ) ? $meta['Name'] : $p['name'],
			$p['version'], 'wp plugin list', $details, $notes );
	}
}

foreach ( get_mu_plugins() as $file => $meta ) {
	vl_component( $inventory, 'plugin', preg_replace( '/\.php$/', '', basename( $file ) ), $meta['Name'], $meta['Version'],
		'wp-content/mu-plugins', array( 'status' => 'must-use', 'file' => $file ),
		array( 'Must-use plugin: always active and not shown in the normal plugin list.' ) );
}

foreach ( get_dropins() as $file => $meta ) {
	$inventory['environment']['dropins'][] = array(
		'file'   => $file,
		'name'   => isset( $meta['Name'] ) ? $meta['Name'] : '',
		'author' => isset( $meta['Author'] ) ? $meta['Author'] : '',
	);
}

/* ------------------------------------------------------------------ themes */

$theme_list = vl_wp_json( $inventory, 'theme list --format=json --fields=name,status,version,update,update_version' );
if ( is_array( $theme_list ) ) {
	foreach ( $theme_list as $t ) {
		$theme  = wp_get_theme( $t['name'] );
		$parent = $theme->parent() ? $theme->parent()->get_stylesheet() : null;
		$notes  = array();
		if ( 'inactive' === $t['status'] ) {
			$notes[] = 'Inactive theme: still reachable on the server. Keep one default theme, remove the rest.';
		}
		vl_component( $inventory, 'theme', $t['name'], $theme->get( 'Name' ), $t['version'], 'wp theme list',
			array(
				'status'        => $t['status'],
				'updateVersion' => ( 'available' === $t['update'] ) ? $t['update_version'] : null,
				'parent'        => $parent,
			),
			$notes );
	}
}

/* ------------------------------------------------------------------ OS + packages */

$os = array();
if ( is_readable( '/etc/os-release' ) ) {
	foreach ( file( '/etc/os-release', FILE_IGNORE_NEW_LINES ) as $line ) {
		if ( preg_match( '/^(ID|VERSION_ID|PRETTY_NAME|VERSION_CODENAME)=(.*)$/', $line, $m ) ) {
			$os[ strtolower( $m[1] ) ] = trim( $m[2], '"' );
		}
	}
}
$inventory['environment']['os']     = $os;
$inventory['environment']['kernel'] = php_uname( 'r' );

$pkg_patterns = 'apache2 httpd nginx openlitespeed lsws mariadb-server mysql-server mysql-community-server '
	. 'percona-server-server openssl php* libapache2-mod-php*';
$dpkg = vl_shell( "dpkg-query -W -f='\${Package}\\t\${Version}\\t\${db:Status-Abbrev}\\n' $pkg_patterns" );
if ( $dpkg && false === strpos( $dpkg, 'not found' ) ) {
	foreach ( explode( "\n", $dpkg ) as $line ) {
		$parts = explode( "\t", $line );
		if ( 3 === count( $parts ) && 0 === strpos( trim( $parts[2] ), 'ii' ) ) {
			$inventory['packages'][] = array( 'manager' => 'dpkg', 'name' => $parts[0], 'version' => $parts[1] );
		}
	}
} else {
	$rpm = vl_shell( "rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 'httpd' 'nginx' 'openlitespeed' 'mariadb*-server' 'mysql*-server' 'php*' 'openssl'" );
	if ( $rpm && false === strpos( $rpm, 'not found' ) ) {
		foreach ( explode( "\n", $rpm ) as $line ) {
			$parts = explode( "\t", $line );
			if ( 2 === count( $parts ) ) {
				$inventory['packages'][] = array( 'manager' => 'rpm', 'name' => $parts[0], 'version' => $parts[1] );
			}
		}
	}
}
if ( ! $inventory['packages'] ) {
	$apk = vl_shell( 'apk info -v 2>/dev/null' ); // Alpine: "name-1.2.3-r0" per line
	if ( $apk ) {
		foreach ( explode( "\n", $apk ) as $line ) {
			if ( preg_match( '/^((?:apache2|nginx|mariadb|mysql|php\d*|openssl)[a-z0-9-]*)-(\d[^-]*-r\d+)$/', trim( $line ), $m ) ) {
				$inventory['packages'][] = array( 'manager' => 'apk', 'name' => $m[1], 'version' => $m[2] );
			}
		}
	}
}
$distro = isset( $os['id'] ) ? $os['id'] : null;

/** First installed package matching the prefixes, in order of preference (exact name wins). */
function vl_package_version( $inv, $prefixes ) {
	foreach ( $prefixes as $prefix ) {
		foreach ( $inv['packages'] as $pkg ) {
			if ( $pkg['name'] === $prefix ) {
				return $pkg;
			}
		}
		foreach ( $inv['packages'] as $pkg ) {
			if ( 0 === strpos( $pkg['name'], $prefix ) ) {
				return $pkg;
			}
		}
	}
	return null;
}

function vl_distro_note( $pkg, $distro ) {
	if ( ! $pkg ) {
		return array();
	}
	return array( sprintf(
		'Installed from %s package %s %s: security fixes may be backported without changing the upstream version, so version matches can be false positives. Check the %s security tracker for this package version.',
		$distro ? $distro : 'a distribution', $pkg['name'], $pkg['version'], $distro ? $distro : 'distribution'
	) );
}

/* ------------------------------------------------------------------ PHP */

/*
 * WP-CLI runs the CLI PHP binary; the website may be served by another PHP (php-fpm pool of another
 * version, cPanel/Plesk handler, LiteSpeed lsphp). Evidence, strongest first:
 *   1. X-Powered-By header of a loopback request to the site (only if expose_php is on)
 *   2. PHP handler in .htaccess (cPanel/CloudLinux: application/x-httpd-ea-php82)
 *   3. PHP socket/handler named in the web server config that serves this WordPress folder
 *   4. Apache mod_php module
 *   5. the only running php-fpm master process
 * A branch ("8.2") is resolved to the exact version by asking that branch's binary.
 */
function vl_php_branch_from( $text ) {
	if ( preg_match( '/(?:ea-|alt-|ls)?php-?([5-9])\.?(\d{1,2})(?=[-_.\/\s;"\'\)]|$)/i', (string) $text, $m ) ) {
		return $m[1] . '.' . $m[2];
	}
	return null;
}

function vl_php_exact( $branch ) {
	if ( $branch === PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION ) {
		return PHP_VERSION;
	}
	$compact = str_replace( '.', '', $branch );
	$bins    = array( "php$branch", "php-fpm$branch", "/usr/sbin/php-fpm$branch", "/opt/cpanel/ea-php$compact/root/usr/bin/php",
		"/opt/alt/php$compact/usr/bin/php", "/usr/local/lsws/lsphp$compact/bin/php", "/opt/remi/php$compact/root/usr/bin/php",
		"/opt/plesk/php/$branch/bin/php" );
	foreach ( $bins as $bin ) {
		$ver = vl_first_match( '/PHP (\d+\.\d+\.\d+)/', vl_shell( escapeshellcmd( $bin ) . ' -v' ) );
		if ( $ver && 0 === strpos( $ver, $branch . '.' ) ) {
			return $ver;
		}
	}
	return null;
}

$web_php = array();
$loopback = wp_remote_get( home_url( '/' ), array(
	'timeout'     => 10,
	'redirection' => 0, // the first answer comes from this site's PHP; a redirect may lead to a CDN or another host
	'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // same as WordPress' own loopback checks
) );
if ( is_wp_error( $loopback ) ) {
	$inventory['errors'][] = 'Loopback request to the site failed: ' . $loopback->get_error_message();
} else {
	$xpb = (string) wp_remote_retrieve_header( $loopback, 'x-powered-by' );
	if ( preg_match( '#PHP/(\d+\.\d+\.\d+)#', $xpb, $m ) ) {
		$web_php[] = array( 'version' => $m[1], 'branch' => null, 'source' => 'X-Powered-By of a request to ' . home_url( '/' ), 'confidence' => 'high' );
	}
}
foreach ( array( ABSPATH . '.htaccess', dirname( ABSPATH ) . '/.htaccess' ) as $htaccess ) {
	if ( is_readable( $htaccess ) && preg_match( '/^\s*(?:AddHandler|SetHandler|AddType)\s+[^\n]*x-httpd-(?:ea-|alt-)?(php[^\s]*)/mi', (string) file_get_contents( $htaccess ), $m ) ) {
		$branch = vl_php_branch_from( $m[1] );
		if ( $branch ) {
			$web_php[] = array( 'version' => null, 'branch' => $branch, 'source' => "PHP handler in $htaccess", 'confidence' => 'high' );
		}
	}
}
$conf_dirs = array_values( array_filter( array( '/etc/nginx', '/etc/apache2', '/etc/httpd', '/usr/local/lsws/conf', '/usr/local/apache/conf', '/etc/php' ), 'is_dir' ) );
if ( $conf_dirs ) {
	$site_dir = rtrim( ABSPATH, '/' );
	$files    = vl_shell( 'grep -rlsF ' . escapeshellarg( $site_dir ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $conf_dirs ) ) );
	foreach ( array_filter( explode( "\n", (string) $files ) ) as $file ) {
		if ( ! is_file( $file ) || ! is_readable( $file ) || filesize( $file ) > 1048576 ) {
			continue;
		}
		$text   = (string) file_get_contents( $file );
		$branch = 0 === strpos( $file, '/etc/php/' ) ? vl_php_branch_from( str_replace( '/etc/php/', 'php', $file ) ) // fpm pool for this folder
			: ( preg_match( '/(?:fastcgi_pass|proxy:unix:|SetHandler|lsapi|AddHandler|extprocessor)[^\n]*/i', $text, $m ) ? vl_php_branch_from( $m[0] ) : null );
		if ( $branch ) {
			$web_php[] = array( 'version' => null, 'branch' => $branch, 'source' => "web server/PHP config for this folder: $file", 'confidence' => 'medium' );
		}
	}
}
$modules = vl_shell( 'apache2ctl -M 2>/dev/null || httpd -M 2>/dev/null' );
if ( $modules && preg_match( '/php\d*_module/', $modules ) ) {
	$libphp = array_merge( glob( '/usr/lib/apache2/modules/libphp*.so' ) ?: array(), glob( '/usr/lib64/httpd/modules/libphp*.so' ) ?: array(),
		glob( '/usr/local/apache2/modules/libphp*.so' ) ?: array() );
	$branch = $libphp ? vl_php_branch_from( basename( $libphp[0] ) ) : null;
	$web_php[] = array( 'version' => $branch ? null : PHP_VERSION, 'branch' => $branch, 'confidence' => 'medium',
		'source' => 'Apache mod_php' . ( $libphp ? ' (' . $libphp[0] . ')' : ' (same build as the CLI)' ) );
}
$masters = array();
foreach ( explode( "\n", (string) vl_shell( 'ps -eo args' ) ) as $line ) {
	if ( preg_match( '/php-fpm[^:]*: master process \(([^)]+)\)/', $line, $m ) ) {
		$masters[ $m[1] ] = vl_php_branch_from( $m[1] ) ?: vl_php_branch_from( $line );
	}
}
if ( 1 === count( $masters ) ) {
	$conf      = key( $masters );
	$web_php[] = array( 'version' => current( $masters ) ? null : vl_first_match( '/PHP (\d+\.\d+\.\d+)/', vl_shell( 'php-fpm -v' ) ),
		'branch' => current( $masters ), 'source' => "only running php-fpm ($conf)", 'confidence' => 'low' );
}
foreach ( $web_php as &$candidate ) {
	if ( ! $candidate['version'] && $candidate['branch'] ) {
		$candidate['version'] = vl_php_exact( $candidate['branch'] );
	}
}
unset( $candidate );

$web_selected = null;
foreach ( $web_php as $candidate ) {
	if ( $candidate['version'] || $candidate['branch'] ) {
		$web_selected = $candidate;
		break;
	}
}
$cli_branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
$php_notes  = array();
$php_ver    = PHP_VERSION;
$php_source = 'PHP_VERSION (CLI)';
if ( $web_selected && $web_selected['version'] ) {
	$php_ver    = $web_selected['version'];
	$php_source = $web_selected['source'];
	if ( $php_ver !== PHP_VERSION ) {
		$php_notes[] = 'The website uses PHP ' . $php_ver . ' (' . $web_selected['source'] . '); WP-CLI runs PHP ' . PHP_VERSION . '.';
	}
} elseif ( $web_selected ) {
	$php_notes[] = 'The website probably uses PHP ' . $web_selected['branch'] . ' (' . $web_selected['source'] . '), but its exact version could not be determined; the version shown is the CLI\'s (' . PHP_VERSION . ').';
} else {
	$php_notes[] = 'Version of the PHP binary running WP-CLI; the PHP used by the website could not be determined (compare with Tools > Site Health > Info > Server).';
}
$php_branch = implode( '.', array_slice( explode( '.', $php_ver ), 0, 2 ) );
$php_pkg    = vl_package_version( $inventory, array( 'php' . $php_branch . '-fpm', 'php' . $php_branch, 'php-common', 'php' ) );
vl_component( $inventory, 'server', 'php', 'PHP', $php_ver, $php_source,
	array( 'sapi' => PHP_SAPI, 'package' => $php_pkg, 'cliVersion' => PHP_VERSION, 'webCandidates' => $web_php ),
	array_merge( $php_notes, vl_distro_note( $php_pkg, $distro ) ) );

$inventory['environment']['php'] = array(
	'version'           => PHP_VERSION,
	'webVersion'        => $web_selected ? ( $web_selected['version'] ? $web_selected['version'] : $web_selected['branch'] ) : null,
	'webCandidates'     => $web_php,
	'extensions'        => get_loaded_extensions(),
	'expose_php'        => ini_get( 'expose_php' ),
	'display_errors'    => ini_get( 'display_errors' ),
	'allow_url_include' => ini_get( 'allow_url_include' ),
	'allow_url_fopen'   => ini_get( 'allow_url_fopen' ),
	'disable_functions' => ini_get( 'disable_functions' ),
	'session.cookie_secure'   => ini_get( 'session.cookie_secure' ),
	'session.cookie_httponly' => ini_get( 'session.cookie_httponly' ),
);

/* ------------------------------------------------------------------ database server */

$db_info = method_exists( $wpdb, 'db_server_info' ) ? $wpdb->db_server_info() : $wpdb->get_var( 'SELECT VERSION()' );
if ( $db_info ) {
	$is_maria = false !== stripos( $db_info, 'mariadb' );
	$db_ver   = vl_first_match( '/(\d+\.\d+\.\d+)/', preg_replace( '/^5\.5\.5-/', '', $db_info ) ); // MariaDB's 5.5.5- prefix
	$db_pkg   = vl_package_version( $inventory, $is_maria ? array( 'mariadb-server' ) : array( 'mysql-server', 'mysql-community-server', 'percona-server-server' ) );
	$db_notes = vl_distro_note( $db_pkg, $distro );
	if ( 'localhost' !== DB_HOST && 0 !== strpos( DB_HOST, '127.' ) && 0 !== strpos( DB_HOST, 'localhost:' ) ) {
		$db_notes[] = 'Database runs on a separate host (' . DB_HOST . '); OS packages listed here do not describe it.';
	}
	vl_component( $inventory, 'server', $is_maria ? 'mariadb' : 'mysql', $is_maria ? 'MariaDB' : 'MySQL', $db_ver,
		'SELECT VERSION()', array( 'raw' => $db_info, 'package' => $db_pkg ), $db_notes );
}

/* ------------------------------------------------------------------ web server */

$web_candidates = array(
	array( 'apache', 'Apache HTTP Server', 'apache2 -v', '#Apache/(\d+\.\d+\.\d+)#', array( 'apache2', 'httpd' ) ),
	array( 'apache', 'Apache HTTP Server', 'httpd -v', '#Apache/(\d+\.\d+\.\d+)#', array( 'httpd', 'apache2' ) ),
	array( 'nginx', 'nginx', 'nginx -v', '#nginx/(\d+\.\d+\.\d+)#', array( 'nginx' ) ),
	array( 'openlitespeed', 'OpenLiteSpeed', '/usr/local/lsws/bin/lshttpd -v', '#(\d+\.\d+(?:\.\d+)?)#', array( 'openlitespeed' ) ),
);
$web_found = false;
foreach ( $web_candidates as $c ) {
	$out = vl_shell( $c[2] );
	$ver = vl_first_match( $c[3], $out );
	if ( $ver ) {
		$slug = $c[0];
		$name = $c[1];
		if ( 'openlitespeed' === $slug && false === stripos( (string) $out, 'openlitespeed' ) ) {
			$slug = 'litespeed';
			$name = 'LiteSpeed Web Server';
		}
		$pkg = vl_package_version( $inventory, $c[4] );
		vl_component( $inventory, 'server', $slug, $name, $ver, $c[2], array( 'package' => $pkg ), vl_distro_note( $pkg, $distro ) );
		$web_found = true;
		break;
	}
}
if ( ! $web_found ) {
	foreach ( array( array( 'apache2', 'apache' ), array( 'httpd', 'apache' ), array( 'nginx', 'nginx' ), array( 'openlitespeed', 'openlitespeed' ) ) as $map ) {
		$pkg = vl_package_version( $inventory, array( $map[0] ) );
		if ( $pkg ) {
			$upstream = vl_first_match( '/^(?:\d+:)?(\d+\.\d+(?:\.\d+)?)/', $pkg['version'] );
			vl_component( $inventory, 'server', $map[1], null, $upstream, 'package ' . $pkg['name'], array( 'package' => $pkg ),
				vl_distro_note( $pkg, $distro ) );
			$web_found = true;
			break;
		}
	}
}
if ( ! $web_found ) {
	$inventory['errors'][] = 'Web server not detected (no shell access, or it runs in another container/host).';
}

/* ------------------------------------------------------------------ bundled libraries */

$lib_roots = array_merge(
	glob( WP_PLUGIN_DIR . '/*', GLOB_ONLYDIR ) ?: array(),
	glob( get_theme_root() . '/*', GLOB_ONLYDIR ) ?: array()
);
foreach ( $lib_roots as $root ) {
	$owner = ( 0 === strpos( $root, WP_PLUGIN_DIR ) ? 'plugin:' : 'theme:' ) . basename( $root );
	foreach ( array( $root . '/vendor/composer/installed.json', $root . '/lib/vendor/composer/installed.json' ) as $installed ) {
		if ( ! is_readable( $installed ) ) {
			continue;
		}
		$data     = json_decode( (string) file_get_contents( $installed ), true );
		$packages = isset( $data['packages'] ) ? $data['packages'] : ( is_array( $data ) ? $data : array() ); // Composer 2 vs 1
		foreach ( $packages as $pkg ) {
			if ( isset( $pkg['name'], $pkg['version'] ) ) {
				$inventory['libraries'][] = array(
					'ecosystem' => 'composer',
					'name'      => $pkg['name'],
					'version'   => ltrim( $pkg['version'], 'v' ),
					'in'        => $owner,
				);
			}
		}
	}
}

/*
 * JavaScript libraries bundled in plugins/themes (the same approach as retire.js). Three ways, strongest first:
 *   banner   regex on the first 4 KB (license comment, e.g. "/*! jQuery v3.5.1")
 *   content  for files whose name contains `hint`: regex on the whole file (minified builds without banner)
 *   file     version in the file name ("jquery-3.5.1.min.js"), using `hint` as the name
 * Keys are npm package names, which is how VulLink stores their advisories (GitHub Advisory Database, npm).
 * Keep the list in sync with NPM_PACKAGES in VulLink-Data-Pipeline/sources/ghsa.py (a test checks it).
 */
$vl_v  = '(\d+\.\d+\.\d+)';
$vl_js_signatures = array(
	'jquery'              => array( 'banner' => "/(?:\/\*!?|^\s*\*)\s*jQuery (?:JavaScript Library )?v{$vl_v}/m", 'hint' => 'jquery' ),
	'jquery-ui'           => array( 'banner' => "/jQuery UI - v{$vl_v}/", 'hint' => 'jquery-ui' ),
	'jquery-migrate'      => array( 'banner' => "/jQuery Migrate (?:- )?v{$vl_v}/", 'hint' => 'jquery-migrate' ),
	'jquery-validation'   => array( 'banner' => "/jQuery Validation Plugin - v{$vl_v}/", 'hint' => 'jquery.validate' ),
	'bootstrap'           => array( 'banner' => "/Bootstrap v{$vl_v}/", 'hint' => 'bootstrap' ),
	'popper.js'           => array( 'banner' => "/Popper\.js v{$vl_v}/", 'hint' => 'popper' ),
	'@popperjs/core'      => array( 'banner' => "/@popperjs\/core v{$vl_v}/" ),
	'lodash'              => array( 'banner' => "/@license\s+Lodash[\s\S]{0,600}?VERSION\s*=\s*['\"]{$vl_v}/", 'hint' => 'lodash',
		'content' => "/VERSION\s*=\s*['\"]{$vl_v}['\"]/" ),
	'underscore'          => array( 'banner' => "/\/\/\s+Underscore\.js {$vl_v}/", 'hint' => 'underscore' ),
	'backbone'            => array( 'banner' => "/\/\/\s+Backbone\.js {$vl_v}/", 'hint' => 'backbone',
		'content' => "/VERSION\s*=\s*['\"]{$vl_v}['\"]/" ),
	'moment'              => array( 'banner' => "/moment\.js\s*\/\/! version : {$vl_v}/", 'hint' => 'moment',
		'content' => "/\.version\s*=\s*['\"]{$vl_v}['\"]/" ),
	'handlebars'          => array( 'banner' => "/handlebars v{$vl_v}/i", 'hint' => 'handlebars' ),
	'vue'                 => array( 'banner' => "/Vue\.js v{$vl_v}/", 'hint' => 'vue' ),
	'angular'             => array( 'banner' => "/AngularJS v{$vl_v}/", 'hint' => 'angular' ),
	'react'               => array( 'banner' => "/@license React v{$vl_v}/" ),
	'dompurify'           => array( 'banner' => "/@license DOMPurify {$vl_v}/", 'hint' => 'purify',
		'content' => "/\.version\s*=\s*['\"]{$vl_v}['\"]/" ),
	'select2'             => array( 'banner' => "/Select2 {$vl_v}/", 'hint' => 'select2' ),
	'chart.js'            => array( 'banner' => "/Chart\.js v{$vl_v}/", 'hint' => 'chart' ),
	'swiper'              => array( 'banner' => "/Swiper {$vl_v}/", 'hint' => 'swiper' ),
	'slick-carousel'      => array( 'banner' => "/\|___\/[\s\S]{0,200}?Version: {$vl_v}/", 'hint' => 'slick' ),
	'owl.carousel'        => array( 'banner' => "/Owl Carousel v{$vl_v}/", 'hint' => 'owl.carousel' ),
	'magnific-popup'      => array( 'banner' => "/Magnific Popup - v{$vl_v}/", 'hint' => 'magnific-popup' ),
	'isotope-layout'      => array( 'banner' => "/Isotope (?:PACKAGED )?v{$vl_v}/", 'hint' => 'isotope' ),
	'masonry-layout'      => array( 'banner' => "/Masonry (?:PACKAGED )?v{$vl_v}/", 'hint' => 'masonry' ),
	'imagesloaded'        => array( 'banner' => "/imagesLoaded (?:PACKAGED )?v{$vl_v}/", 'hint' => 'imagesloaded' ),
	'flickity'            => array( 'banner' => "/Flickity (?:PACKAGED )?v{$vl_v}/", 'hint' => 'flickity' ),
	'sweetalert2'         => array( 'banner' => "/sweetalert2 v{$vl_v}/i", 'hint' => 'sweetalert2',
		'content' => "/\.version\s*=\s*['\"]{$vl_v}['\"]/" ),
	'datatables.net'      => array( 'banner' => "/DataTables {$vl_v}/", 'hint' => 'datatables' ),
	'@fancyapps/fancybox' => array( 'banner' => "/fancyBox v{$vl_v}/", 'hint' => 'fancybox' ),
	'clipboard'           => array( 'banner' => "/clipboard\.js v{$vl_v}/", 'hint' => 'clipboard' ),
	'video.js'            => array( 'banner' => "/Video\.js {$vl_v}/", 'hint' => 'video' ),
	'js-cookie'           => array( 'banner' => "/JavaScript Cookie v{$vl_v}/", 'hint' => 'js.cookie' ),
	'photoswipe'          => array( 'banner' => "/PhotoSwipe - v{$vl_v}/", 'hint' => 'photoswipe' ),
	'lightbox2'           => array( 'banner' => "/Lightbox v{$vl_v}/", 'hint' => 'lightbox' ),
	'axios'               => array( 'banner' => "/axios v{$vl_v}/i", 'hint' => 'axios' ),
);
$vl_js_max_files   = 3000;    // per plugin/theme
$vl_js_max_content = 2097152; // whole-file reads only for files named after a library, up to 2 MB

/** [library, version] pairs found in one JS file. */
function vl_js_detect( $path, $signatures, $max_content ) {
	$hits = array();
	$head = (string) @file_get_contents( $path, false, null, 0, 4096 );
	foreach ( $signatures as $lib => $sig ) {
		if ( preg_match( $sig['banner'], $head, $m ) ) {
			$hits[ $lib ] = $m[1];
		}
	}
	if ( $hits ) {
		return $hits;
	}
	$base = strtolower( basename( $path ) );
	foreach ( $signatures as $lib => $sig ) {
		if ( empty( $sig['hint'] ) || 0 !== strpos( $base, $sig['hint'] ) ) {
			continue;
		}
		// "jquery-3.5.1.min.js", "jquery.min.3.5.1.js" (but not "jquery-ui-..." for jquery: the version must follow the hint)
		if ( preg_match( '/^' . preg_quote( $sig['hint'], '/' ) . '[.-](?:min[.-])?v?(\d+\.\d+\.\d+)(?:[.-]min)?\.js$/', $base, $m ) ) {
			$hits[ $lib ] = $m[1];
		} elseif ( ! empty( $sig['content'] ) && filesize( $path ) <= $max_content
			&& preg_match( $sig['content'], (string) file_get_contents( $path ), $m ) ) {
			$hits[ $lib ] = $m[1];
		}
	}
	return $hits;
}

foreach ( $lib_roots as $root ) {
	$owner = ( 0 === strpos( $root, WP_PLUGIN_DIR ) ? 'plugin:' : 'theme:' ) . basename( $root );
	$found = array();
	$seen  = 0;
	$it    = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) );
	foreach ( $it as $file ) {
		$name = $file->getFilename();
		if ( 'package.json' === $name && false !== strpos( $file->getPath(), '/node_modules/' ) ) {
			// a shipped node_modules folder: exact name and version
			$pkg = json_decode( (string) file_get_contents( $file->getPathname(), false, null, 0, 65536 ), true );
			if ( isset( $pkg['name'], $pkg['version'] ) && is_string( $pkg['name'] ) && is_string( $pkg['version'] ) ) {
				$found[ $pkg['name'] . '@' . $pkg['version'] ] = array( $pkg['name'], $pkg['version'], $file->getPathname() );
			}
			continue;
		}
		if ( '.js' !== substr( $name, -3 ) || ++$seen > $vl_js_max_files ) {
			continue;
		}
		foreach ( vl_js_detect( $file->getPathname(), $vl_js_signatures, $vl_js_max_content ) as $lib => $ver ) {
			if ( ! isset( $found[ "$lib@$ver" ] ) ) {
				$found[ "$lib@$ver" ] = array( $lib, $ver, $file->getPathname() );
			}
		}
	}
	foreach ( $found as $lib ) {
		$inventory['libraries'][] = array(
			'ecosystem' => 'npm',
			'name'      => $lib[0],
			'version'   => $lib[1],
			'in'        => $owner,
			'file'      => substr( $lib[2], strlen( $root ) + 1 ),
		);
	}
}

/* ------------------------------------------------------------------ integrity */

if ( $vl_skip_checksums ) {
	$inventory['integrity']['skipped'] = true;
} else {
	$core = WP_CLI::runcommand( 'core verify-checksums', array( 'return' => 'all', 'exit_error' => false, 'launch' => false ) );
	$core_msgs = array_values( array_filter( array_map( 'trim', explode( "\n", $core->stderr ) ) ) );
	$inventory['integrity']['core'] = array( 'ok' => 0 === (int) $core->return_code, 'messages' => array_slice( $core_msgs, 0, 50 ) );

	$plugin_check = WP_CLI::runcommand( 'plugin verify-checksums --all --format=json',
		array( 'return' => 'all', 'exit_error' => false, 'launch' => false ) );
	$mismatches = json_decode( (string) $plugin_check->stdout, true );
	$inventory['integrity']['plugins'] = array(
		'ok'         => 0 === (int) $plugin_check->return_code,
		'mismatches' => is_array( $mismatches ) ? array_slice( $mismatches, 0, 200 ) : array(),
		'messages'   => array_slice( array_values( array_filter( array_map( 'trim', explode( "\n", $plugin_check->stderr ) ) ) ), 0, 50 ),
	);
}

// PHP files in uploads are a classic web shell indicator (uploads should only hold media).
$uploads = wp_get_upload_dir();
if ( ! empty( $uploads['basedir'] ) && is_dir( $uploads['basedir'] ) ) {
	$php_in_uploads = array();
	$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $uploads['basedir'], FilesystemIterator::SKIP_DOTS ) );
	foreach ( $it as $file ) {
		if ( preg_match( '/\.(php\d?|phtml|phar)$/i', $file->getFilename() ) && 'index.php' !== $file->getFilename() ) {
			$php_in_uploads[] = substr( $file->getPathname(), strlen( ABSPATH ) );
			if ( count( $php_in_uploads ) >= 50 ) {
				break;
			}
		}
	}
	$inventory['integrity']['phpInUploads'] = $php_in_uploads;
}

/* ------------------------------------------------------------------ configuration */

$config_file = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
$config      = array(
	'WP_DEBUG'                   => defined( 'WP_DEBUG' ) && WP_DEBUG,
	'WP_DEBUG_DISPLAY'           => defined( 'WP_DEBUG_DISPLAY' ) ? (bool) WP_DEBUG_DISPLAY : true,
	'WP_DEBUG_LOG'               => defined( 'WP_DEBUG_LOG' ) ? WP_DEBUG_LOG : false,
	'DISALLOW_FILE_EDIT'         => defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT,
	'DISALLOW_FILE_MODS'         => defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS,
	'FORCE_SSL_ADMIN'            => defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN,
	'AUTOMATIC_UPDATER_DISABLED' => defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED,
	'WP_AUTO_UPDATE_CORE'        => defined( 'WP_AUTO_UPDATE_CORE' ) ? WP_AUTO_UPDATE_CORE : 'minor (default)',
	'table_prefix'               => $wpdb->prefix,
	'xmlrpc_enabled'             => (bool) apply_filters( 'xmlrpc_enabled', true ),
	'auto_update_plugins'        => count( (array) get_site_option( 'auto_update_plugins', array() ) ),
);
// Salt/key names that are missing or still the sample value (names only, never the values).
$config['default_salts'] = array();
foreach ( array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' ) as $salt ) {
	if ( ! defined( $salt ) || '' === constant( $salt ) || 'put your unique phrase here' === constant( $salt ) ) {
		$config['default_salts'][] = $salt;
	}
}
$config['file']             = $config_file;
$config['file_mode']        = is_file( $config_file ) ? sprintf( '%04o', fileperms( $config_file ) & 0777 ) : null;
$config['base_prefix']      = $wpdb->base_prefix;
$config['debug_log_public'] = true === $config['WP_DEBUG_LOG'] && file_exists( WP_CONTENT_DIR . '/debug.log' );
$inventory['environment']['wpConfig'] = $config;

/* ------------------------------------------------------------------ users */

$admins = get_users( array( 'role' => 'administrator', 'fields' => array( 'user_login' ) ) );
if ( is_multisite() ) {
	$admins = array_merge( $admins, array_map( function ( $login ) {
		return (object) array( 'user_login' => $login );
	}, get_super_admins() ) );
}
$admin_logins = array_values( array_unique( array_map( function ( $u ) {
	return $u->user_login;
}, $admins ) ) );
$inventory['environment']['administrators'] = array( 'count' => count( $admin_logins ), 'logins' => $admin_logins );

/* ------------------------------------------------------------------ output */

$vl_json = wp_json_encode( $inventory, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n";
if ( $vl_output ) {
	$old_umask = umask( 077 );
	$written   = file_put_contents( $vl_output, $vl_json );
	umask( $old_umask );
	if ( false === $written ) {
		vl_abort( "could not write $vl_output" );
	}
	chmod( $vl_output, 0600 ); // also when the file already existed with wider permissions
	fwrite( STDERR, "Inventory written to $vl_output (permissions 600). Copy it to your machine, then delete it here.\n" );
} else {
	echo $vl_json;
}
