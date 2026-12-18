using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OAuch.Database;
using OAuch.Helpers;
using OAuch.Shared;
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace OAuch {
    public class Program {
        public static void Main(string[] args) {
#if DEBUG
            Debug.WriteLine("Running on " + RuntimeInformation.FrameworkDescription);
            _certificate = LoadCertificate("oauch.io");
            _certificate ??= LoadCertificate("localhost");
#endif
            SetupExceptionHandling();

            var h = CreateHostBuilder(args).Build();
            ServiceLocator.Configure(h.Services);
            using (var db = new OAuchDbContext()) {
                db.Database.EnsureCreated();
            }
            h.Run();
        }

#if DEBUG
        private static X509Certificate2? LoadCertificate(string subject) {
            var cert = LoadCertificate(subject, StoreLocation.CurrentUser);
            cert ??= LoadCertificate(subject, StoreLocation.LocalMachine);
            return cert;
        }
        private static X509Certificate2? LoadCertificate(string subject, StoreLocation location) {
            try {
                using var store = new X509Store(StoreName.My, location);
                store.Open(OpenFlags.ReadOnly);
                var certificate = store.Certificates.Find(
                    X509FindType.FindBySubjectName,
                    subject, false);

                if (certificate.Count == 0) {
                    return null;
                }
                return certificate[0];
            } catch {
                return null;
            }
        }
        private static X509Certificate2? _certificate;
#endif

        public static IHostBuilder CreateHostBuilder(string[] args) =>
            Host.CreateDefaultBuilder(args)
                .ConfigureWebHostDefaults(webBuilder => {
                    webBuilder.UseStartup<Startup>();
#if DEBUG
                    // This certificate is a self-signed certificate loaded from the local certificate store. It is used for development purposes only. In production, a valid certificate should be used.
                    if (_certificate != null)
                        webBuilder.UseKestrel(options => options.ConfigureEndpointDefaults(listenOptions => listenOptions.UseHttps(_certificate)));
#endif
                    // If no certificate was configured (Kestrel:Certificates:Default), fall back to a self-signed certificate.
                    // The dev certificate is not suitable here: it is not available in containers and it expires after a year.
                    webBuilder.ConfigureKestrel((context, options) => {
                        if (context.HostingEnvironment.IsDevelopment() || SelfSignedCertificateProvider.IsCertificateConfigured(context.Configuration))
                            return;
                        var logger = options.ApplicationServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(SelfSignedCertificateProvider));
                        var certificate = SelfSignedCertificateProvider.GetOrCreate(context.Configuration[SelfSignedCertificateProvider.StoragePathKey], logger);
                        options.ConfigureHttpsDefaults(https => https.ServerCertificate = certificate);
                    });
                });

        private static void SetupExceptionHandling() {

            AppDomain.CurrentDomain.UnhandledException += (s, e) => {
                HandleException(e.ExceptionObject as Exception, e.IsTerminating);
            };
            //AppDomain.CurrentDomain.FirstChanceException += (sender, eventArgs) =>
            //{
            //    HandleException(eventArgs.Exception, false);
            //};
            TaskScheduler.UnobservedTaskException += (s, e) => HandleException(e.Exception, false);
        }
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Style", "IDE0060:Remove unused parameter")]
        private static void HandleException(Exception? e, bool isTerminating) {
            Debug.WriteLine(e?.ToString());
        }
    }
}
