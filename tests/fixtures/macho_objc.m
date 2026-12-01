// Mach-O ObjC fixture (objc2 ABI, no SDK): a root class, a subclass with a property, a category and sends
// through objc_msgSend. Built with clang -fobjc-runtime=macosx, linked by ld64.lld with dynamic lookups.
int puts(const char* s);

__attribute__((objc_root_class))
@interface Base {
    int _count;
}
+ (id)alloc;
- (id)init;
- (int)count;
@end

@interface Counter : Base
@property int step;
- (void)bump:(int)by;
@end

@implementation Base
+ (id)alloc { return 0; }
- (id)init { return self; }
- (int)count { return _count; }
@end

@implementation Counter
- (void)bump:(int)by { _count += by * self.step; }
@end

@interface Counter (Extra)
- (int)twice;
@end
@implementation Counter (Extra)
- (int)twice { return [self count] * 2; }
@end

@interface Counter (Logging)
- (void)log:(const char*)msg;
+ (int)version;
@end
@implementation Counter (Logging)
- (void)log:(const char*)msg { puts(msg); [self bump:1]; }
+ (int)version { return 3; }
@end

int start(void) {
    Counter* c = [[Counter alloc] init];
    [c bump:3];
    [c log:"bumped"];
    return [c twice] + [Counter version];
}
